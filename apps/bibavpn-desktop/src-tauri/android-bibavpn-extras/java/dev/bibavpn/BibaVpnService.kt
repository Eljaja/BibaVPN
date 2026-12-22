package dev.bibavpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.IpPrefix
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.PowerManager
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import java.net.Inet4Address
import java.net.InetAddress
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import androidx.core.app.NotificationCompat
import dev.bibavpn.core.BibaNative
import dev.bibavpn.core.VpnProtect
import engine.Engine
import engine.Key
import org.json.JSONObject

/**
 * Запускает Rust SOCKS5→BibaVPN, затем поднимает системный VPN (TUN) и tun2socks на 127.0.0.1:1080.
 */
class BibaVpnService : VpnService() {

    /** После [stopTunnelAndNative] из STOP/abort не повторять в [onDestroy] — двойной nativeStop может уронить процесс. */
    @Volatile
    private var tunnelTeardownDoneBeforeDestroy: Boolean = false

    /** Разбор стека идёт в воркере ([enqueueTeardownWorker]) — не запускать второй. */
    @Volatile
    private var teardownInProgress: Boolean = false

    /** Поток текущего разбора: [onDestroy] ждёт его недолго, чтобы `nativeStop` успел. */
    @Volatile
    private var teardownThread: Thread? = null

    private val tunLock = Any()
    private var tun2socksThread: Thread? = null
    private var tun2socksSession: Tun2socksLifecycle.Session? = null
    /** Java держит свой dup TUN fd; в Go отдаём отдельный dup, чтобы не спорить за ownership с fdsan. */
    private var tunParcelOrphan: ParcelFileDescriptor? = null
    /** Guarded by tunLock; reuse the live tun2socks credentials during transport recovery. */
    private var activeSessionJson: String? = null
    private var tunnelWakeLock: PowerManager.WakeLock? = null

    /** Старт/стоп Rust JNI: не параллелить с перезапуском после SCREEN_ON. */
    private val nativeLifecycleLock = Any()

    /** Candidate probing runs in the native VPN runtime; TUN and its SOCKS credentials stay live. */
    fun swapMeshPeer(endpoint: String): String {
        fun failure(message: String) = JSONObject().put("ok", false).put("error", message).toString()
        if (Looper.myLooper() == Looper.getMainLooper()) return failure("Peer selection requires a worker")
        val (session, restartElapsed) = synchronized(tunLock) {
            if (stopRequested || !isTunnelActive || stackRestartInProgress) return failure("VPN is not ready")
            val current = activeSessionJson ?: return failure("VPN is not running")
            current to lastFullStackRestartElapsed
        }
        val reply = BibaNative.nativeSwapPeer(endpoint)
        val result = JSONObject(reply)
        if (!result.optBoolean("ok")) return reply
        synchronized(tunLock) {
            if (stopRequested || !isTunnelActive || stackRestartInProgress || activeSessionJson !== session ||
                lastFullStackRestartElapsed != restartElapsed) {
                return failure("VPN changed during peer selection")
            }
            val peer = result.getString("peerUri")
            activeSessionJson = JSONObject(session).put("yb_mesh_peer", peer).toString()
            loadSavedConfigJson()?.let { saved ->
                saveConfig(this, JSONObject(saved).put("yb_mesh_peer", peer).toString())
            }
        }
        return reply
    }

    @Volatile
    private var lastScreenOffElapsed: Long = 0L

    @Volatile
    private var lastFullStackRestartElapsed: Long = 0L

    /**
     * true только после успешного [Engine.start] в потоке tun2socks — до этого SCREEN_ON не трогаем стек
     * (иначе гонка с первым [BibaNative.nativeStart]).
     */
    @Volatile
    private var allowScreenOnStackRestart: Boolean = false

    /** Не запускать второй [BibaNative.nativeStart], пока живёт поток первого bootstrap. */
    private val connectThreadLock = Any()

    @Volatile
    private var connectBootstrapThread: Thread? = null

    private var connectivityManager: ConnectivityManager? = null

    /** Синхронизация с [lastPhysicalNetworkForRestart]: не считать сменой сеть при первом известном состоянии. */
    private val networkTrackingLock = Any()

    /** Last selected physical transport; retained across loss so its WSS sessions get replaced. */
    private var lastPhysicalNetworkForRestart: Network? = null
    private val handover = HandoverRestartPolicy<Network>()
    private var physicalNetworkLost: Boolean = false
    private val physicalNetworks = LinkedHashMap<Network, NetworkCapabilities>()

    /** После смены Wi‑Fi ↔ LTE обновляем underlying network и перезапускаем стек (WSS привязан к старому пути). */
    private val networkRestartHandler = Handler(Looper.getMainLooper())
    private val networkRestartRunnable = Runnable { runPendingNetworkRestart() }

    @Volatile
    private var stackRestartInProgress: Boolean = false

    // Restart requests and worker completion are serialized on the main looper.
    private var stackRestartQueued: Boolean = false
    private var queuedPreservesTunnel: Boolean = true

    /** STOP permanently invalidates the signal held by the previous restart worker. */
    @Volatile
    private var restartSession = RestartSession()
    private val stopRequested: Boolean get() = restartSession.stopRequested

    private val physicalNetworkCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                // Store the callback snapshot before selection; querying capabilities inside a
                // callback can return stale data. Serialize signals and debounce on main.
                networkRestartHandler.post {
                    synchronized(networkTrackingLock) {
                        if (isUsablePhysicalInternet(networkCapabilities)) {
                            physicalNetworks[network] = networkCapabilities
                        } else {
                            physicalNetworks.remove(network)
                        }
                    }
                    refreshPhysicalNetworkSelection()
                }
            }

            override fun onLost(network: Network) {
                networkRestartHandler.post {
                    synchronized(networkTrackingLock) { physicalNetworks.remove(network) }
                    refreshPhysicalNetworkSelection()
                }
            }
        }

    private val screenOnOffReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        lastScreenOffElapsed = SystemClock.elapsedRealtime()
                        if (screenOffBatterySaverEnabled() && isTunnelActive) {
                            releaseTunnelWakeLock()
                            Log.i(TAG, "SCREEN_OFF: wake lock released (screen-off battery saver)")
                        }
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        if (screenOffBatterySaverEnabled() && isTunnelActive) {
                            acquireTunnelWakeLock()
                            Log.i(TAG, "SCREEN_ON: wake lock re-acquired (battery saver)")
                        }
                        maybeRestartStackAfterUnlockEvent(UnlockRestartEvent.SCREEN_ON)
                    }
                    Intent.ACTION_USER_PRESENT -> {
                        if (screenOffBatterySaverEnabled() && isTunnelActive) {
                            acquireTunnelWakeLock()
                            Log.i(TAG, "USER_PRESENT: wake lock re-acquired (battery saver)")
                        }
                        maybeRestartStackAfterUnlockEvent(UnlockRestartEvent.USER_PRESENT)
                    }
                }
            }
        }

    /**
     * После сна восстанавливаем внешний WSS, сохраняя системный VPN и tun2socks.
     * - [Intent.ACTION_SCREEN_ON] без debounce ловит ложные срабатывания (AOD за сотни мс после OFF) — отсекаем короткий интервал.
     * - [Intent.ACTION_USER_PRESENT] — реальная разблокировка; debounce с SCREEN_OFF не применяем (иначе после AOD VPN не восстанавливается).
     */
    private fun maybeRestartStackAfterUnlockEvent(event: UnlockRestartEvent) {
        val now = SystemClock.elapsedRealtime()
        val sinceScreenOffMs = now - lastScreenOffElapsed
        val sinceLastRestartMs = now - lastFullStackRestartElapsed
        val json = loadSavedConfigJson()
        val decision =
            UnlockRestartPolicy.decide(
                event = event,
                nowElapsed = now,
                lastScreenOffElapsed = lastScreenOffElapsed,
                lastFullStackRestartElapsed = lastFullStackRestartElapsed,
                allowRestart = allowScreenOnStackRestart && !stopRequested && isTunnelActive,
                hasSavedConfig = !json.isNullOrBlank(),
            )
        when (decision) {
            is UnlockRestartDecision.Skip ->
                Log.d(
                    TAG,
                    "${event.name}: skip transport restart (decision=${decision.skipReason}; " +
                        "since_screen_off_ms=$sinceScreenOffMs since_last_restart_ms=$sinceLastRestartMs)",
                )
            UnlockRestartDecision.Restart -> {
                Log.i(
                    TAG,
                    "${event.name}: scheduling transport restart (decision=restart; " +
                        "since_screen_off_ms=$sinceScreenOffMs since_last_restart_ms=$sinceLastRestartMs)",
                )
                requestStackRestart(event.name, json!!, preserveTunnel = true)
            }
        }
    }

    // No onBind() override here: VpnService's own onBind(Intent) is how the system framework
    // binds to this service to manage and revoke the VPN. Returning null (as this used to do)
    // suppressed that bind, so onRevoke() below never fired on revocation/hand-off to another
    // VPN app — a fail-open leak for a censorship-circumvention tool. Nothing in this app binds
    // to BibaVpnService (only startService/startForegroundService via the companion object), so
    // there is no custom-binder use case to preserve; the inherited VpnService.onBind() is used
    // as-is.

    /**
     * Система отозвала VPN (включили другое VPN-приложение, выключили в настройках).
     * Стандартная реализация — `stopSelf()`, после чего `onDestroy` разбирал стек синхронно
     * на главном потоке: join tun2socks до 8 с + `nativeStop` до 5 с — ANR. Разбираем в воркере.
     */
    override fun onRevoke() {
        Log.i(TAG, "onRevoke: VPN revoked by the system")
        enqueueTeardownWorker("onRevoke") { stopServiceUnlessRestarted("onRevoke") }
    }

    override fun onCreate() {
        super.onCreate()
        VpnProtect.vpn = this
        ensureChannel()
        val f =
            IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_USER_PRESENT)
            }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenOnOffReceiver, f, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("DEPRECATION")
            registerReceiver(screenOnOffReceiver, f)
        }

        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        runCatching {
            val cm = connectivityManager
            // Seed before callback delivery, including when bootstrap starts immediately.
            for (network in cm?.allNetworks.orEmpty()) {
                val caps = cm?.getNetworkCapabilities(network) ?: continue
                if (isUsablePhysicalInternet(caps)) physicalNetworks[network] = caps
            }
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm?.registerNetworkCallback(request, physicalNetworkCallback)
            Log.i(TAG, "physical network monitor registered (INTERNET|NOT_VPN)")
        }.onFailure { e ->
            Log.w(TAG, "registerNetworkCallback(physical): ${e.message}")
        }
    }

    /** [VpnService.setUnderlyingNetworks] — API 22+; при смене default network без этого трафик VPN может остаться на старом интерфейсе. */
    private fun applyUnderlyingNetworks(networks: Array<Network>) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP_MR1) return
        runCatching {
            setUnderlyingNetworks(networks)
        }.onFailure { e ->
            Log.w(TAG, "setUnderlyingNetworks: ${e.message}")
        }
    }

    private fun runPendingNetworkRestart() {
        networkRestartHandler.removeCallbacks(networkRestartRunnable)
        if (stopRequested || !isTunnelActive) return
        val target = synchronized(networkTrackingLock) { handover.pending } ?: return
        val selected = physicalInternetNetwork(connectivityManager)
        if (target != selected) {
            refreshPhysicalNetworkSelection(selected)
            return
        }
        val delay = synchronized(networkTrackingLock) {
            handover.pollDelayMs(
                lastPhysicalNetworkForRestart,
                SystemClock.elapsedRealtime(),
                lastFullStackRestartElapsed,
                stackRestartInProgress,
            )
        } ?: return
        if (delay > 0L) {
            networkRestartHandler.postDelayed(networkRestartRunnable, delay)
            return
        }
        val json = loadSavedConfigJson()
        if (json.isNullOrBlank()) {
            Log.w(TAG, "network change: no saved config, skip transport restart")
            return
        }
        requestStackRestart("network change", json, preserveTunnel = true, targetNetwork = target)
    }

    /** Select a physical transport even when activeNetwork / default callbacks expose the VPN. */
    private fun physicalInternetNetwork(cm: ConnectivityManager?): Network? {
        val active = cm?.activeNetwork
        return synchronized(networkTrackingLock) {
            if (active != null && physicalNetworks.containsKey(active)) return@synchronized active
            var validatedWifi: Network? = null
            var validatedCellular: Network? = null
            var validatedOther: Network? = null
            for ((network, caps) in physicalNetworks) {
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) continue
                when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && validatedWifi == null ->
                        validatedWifi = network
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) && validatedCellular == null ->
                        validatedCellular = network
                    validatedOther == null -> validatedOther = network
                }
            }
            val current = lastPhysicalNetworkForRestart
            val currentCaps = physicalNetworks[current]
            if (current != null && currentCaps != null) {
                // Validation changes alone must not tear down a live Wi-Fi path. A newly
                // validated Wi-Fi may replace cellular, as with the previous transport policy.
                if (currentCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) && validatedWifi != null) {
                    validatedWifi
                } else {
                    current
                }
            } else {
                validatedWifi ?: validatedCellular ?: validatedOther ?: physicalNetworks.keys.firstOrNull()
            }
        }
    }

    private fun refreshPhysicalNetworkSelection(selected: Network? = physicalInternetNetwork(connectivityManager)) {
        if (!isTunnelActive || stopRequested) return
        if (selected != null) {
            handlePhysicalNetworkSignal(selected)
            return
        }
        synchronized(networkTrackingLock) {
            if (lastPhysicalNetworkForRestart == null || physicalNetworkLost) return
            handover.cancel()
            physicalNetworkLost = true
        }
        networkRestartHandler.removeCallbacks(networkRestartRunnable)
        applyUnderlyingNetworks(emptyArray())
        Log.i(TAG, "physical network lost: no replacement yet")
    }

    private fun isUsablePhysicalInternet(caps: NetworkCapabilities): Boolean =
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

    private fun handlePhysicalNetworkSignal(selected: Network) {
        if (!isTunnelActive || stopRequested) return
        var shouldRestart = false
        synchronized(networkTrackingLock) {
            val current = lastPhysicalNetworkForRestart
            // VALIDATED / metering / signal changes on the same physical network do not move
            // protected sockets. In particular, do not clear a pending handover restart here.
            if (current == selected && !physicalNetworkLost) return
            lastPhysicalNetworkForRestart = selected
            physicalNetworkLost = false
            shouldRestart = current != null
            if (shouldRestart) handover.select(selected, SystemClock.elapsedRealtime())
        }
        applyUnderlyingNetworks(arrayOf(selected))
        if (shouldRestart) {
            Log.i(TAG, "physical network changed -> schedule transport restart (selected=$selected)")
            networkRestartHandler.removeCallbacks(networkRestartRunnable)
            networkRestartHandler.post(networkRestartRunnable)
        }
    }

    private fun isCurrentHandover(target: Network): Boolean = synchronized(networkTrackingLock) {
        !physicalNetworkLost && lastPhysicalNetworkForRestart == target && handover.pending == null
    }

    private fun requestStackRestart(
        reason: String,
        json: String,
        preserveTunnel: Boolean = false,
        targetNetwork: Network? = null,
    ) {
        val session = restartSession
        if (session.stopRequested || !isTunnelActive) return
        if (stackRestartInProgress) {
            // Handovers wait in the policy until the worker completes, with their target intact.
            stackRestartQueued = true
            queuedPreservesTunnel = queuedPreservesTunnel && preserveTunnel
            Log.i(TAG, "$reason: restart in progress, queued one follow-up run")
            return
        }
        stackRestartInProgress = true
        lastFullStackRestartElapsed = SystemClock.elapsedRealtime()
        performStackRestart(reason, json, preserveTunnel, targetNetwork, session)
    }

    private fun performStackRestart(
        reason: String,
        json: String,
        preserveTunnel: Boolean,
        targetNetwork: Network?,
        session: RestartSession,
    ) {
        Thread(
            {
                try {
                    synchronized(tunLock) {
                        if (session.stopRequested || !isTunnelActive) return@Thread
                        // A transport-only request must never establish a replacement VPN.
                        val sessionJson = if (preserveTunnel) {
                            activeSessionJson ?: return@Thread
                        } else {
                            configJsonWithSessionSocksAuth(json)
                        }
                        Log.i(TAG, "$reason: begin restart (tun_preserved=$preserveTunnel)")
                        val stopBegin = SystemClock.elapsedRealtime()
                        val nativeStopMs: Long
                        val nativeStartMs: Long
                        val err = synchronized(nativeLifecycleLock) {
                            if (session.stopRequested) return@Thread
                            if (targetNetwork != null && !isCurrentHandover(targetNetwork)) return@Thread
                            if (preserveTunnel) BibaNative.nativeStop() else stopTunnelAndNative()
                            allowScreenOnStackRestart = false
                            nativeStopMs = SystemClock.elapsedRealtime() - stopBegin
                            if (session.stopRequested) return@Thread
                            val nativeStartBegin = SystemClock.elapsedRealtime()
                            val result = session.startWithRecovery(preserveTunnel) {
                                // The latest selection owns recovery if the route changed during stop/backoff.
                                if (targetNetwork != null && !isCurrentHandover(targetNetwork)) return@Thread
                                BibaNative.nativeStart(sessionJson)
                            }
                            nativeStartMs = SystemClock.elapsedRealtime() - nativeStartBegin
                            result
                        }
                        if (session.stopRequested) return@Thread
                        if (err != null) {
                            if (preserveTunnel && synchronized(networkTrackingLock) { handover.pending != null }) return@Thread
                            failStackRestart(session, err)
                            Log.e(TAG, "$reason: nativeStart failed: $err")
                            return@Thread
                        }
                        if (!preserveTunnel && !startVpnTunnel(tun2socksProxyFromSessionJson(sessionJson), sessionJson)) {
                            failStackRestart(session, "vpn_tunnel_start_failed")
                            return@Thread
                        }
                        if (session.stopRequested) return@Thread
                        clearLastConnectError()
                        allowScreenOnStackRestart = true
                        Log.i(TAG, "$reason: restart complete nativeStop_ms=$nativeStopMs nativeStart_ms=$nativeStartMs tun_preserved=$preserveTunnel")
                    }
                } catch (e: Throwable) {
                    Log.e(TAG, "$reason: restart", e)
                    failStackRestart(session, e.message ?: e.javaClass.simpleName)
                } finally {
                    mainHandler.post {
                        val rerun = stackRestartQueued
                        val preserveQueued = queuedPreservesTunnel
                        stackRestartQueued = false
                        queuedPreservesTunnel = true
                        stackRestartInProgress = false
                        if (rerun && !session.stopRequested && isTunnelActive) {
                            val latestJson = loadSavedConfigJson()
                            if (!latestJson.isNullOrBlank()) {
                                requestStackRestart("$reason (queued)", latestJson, preserveQueued)
                            }
                        }
                        runPendingNetworkRestart()
                    }
                }
            },
            "biba-stack-restart",
        ).start()
    }

    private fun failStackRestart(session: RestartSession, error: String) {
        mainHandler.post {
            if (session.stopRequested) return@post
            setLastConnectError(error)
            enqueueTeardownWorker("restart failed") { stopServiceUnlessRestarted("restart failed") }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.i(
            TAG,
            "onStartCommand action=${intent?.action} flags=0x${Integer.toHexString(flags)} startId=$startId",
        )
        when (intent?.action) {
            ACTION_STOP -> {
                enqueueTeardownWorker("ACTION_STOP") { stopServiceUnlessRestarted("ACTION_STOP") }
                return START_NOT_STICKY
            }
            ACTION_SYNC_WAKE_LOCK -> {
                if (isTunnelActive && !screenOffBatterySaverEnabled()) {
                    acquireTunnelWakeLock()
                    Log.i(TAG, "SYNC_WAKE_LOCK: wake lock restored (saver off)")
                }
                return START_STICKY
            }
        }

        val fromExtra = intent?.getStringExtra(EXTRA_CONFIG_JSON)
        val json =
            if (intent?.action == ACTION_ENABLE) {
                loadSavedConfigJson()
            } else {
                fromExtra ?: loadSavedConfigJson()
            }
        if (json.isNullOrBlank()) {
            Log.w(TAG, "no config JSON (intent extra and prefs empty) — stopSelf")
            stopSelf()
            return START_NOT_STICKY
        }

        if (stopRequested) restartSession = RestartSession()

        // Only a cheap parse here: onStartCommand runs on the main looper. Invite decode (JNI) and
        // per-session SOCKS credentials are built in the bootstrap worker / restart thread.
        val socks = runCatching {
            JSONObject(json).optString("socks_bind", SOCKS_LOCAL).ifBlank { SOCKS_LOCAL }
        }.getOrDefault(SOCKS_LOCAL)

        Log.i(
            TAG,
            "bootstrap ${configFingerprint(json)} socks=$socks fromIntentExtra=" +
                "${fromExtra != null && intent?.action != ACTION_ENABLE} action=${intent?.action}",
        )

        startForegroundWithNotification()

        if (intent?.action == ACTION_ENABLE) {
            synchronized(connectThreadLock) {
                if (connectBootstrapThread?.isAlive == true) {
                    Log.w(TAG, "ACTION_ENABLE: bootstrap already running — skip")
                    return START_STICKY
                }
            }
            if (isTunnelActive) {
                Log.i(TAG, "ACTION_ENABLE: tunnel up — full stack refresh")
                requestStackRestart("ACTION_ENABLE", json)
                return START_STICKY
            }
            enqueueBootstrapWorker(json)
            return START_STICKY
        }

        synchronized(connectThreadLock) {
            if (connectBootstrapThread?.isAlive == true) {
                Log.w(TAG, "bootstrap already running — skip duplicate onStartCommand")
                return START_STICKY
            }
        }

        enqueueBootstrapWorker(json)
        return START_STICKY
    }

    private fun startForegroundWithNotification() {
        ensureChannel()
        applyForegroundNotification(buildNotification())
    }

    private fun applyForegroundNotification(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    /** Обновить текст «подключение / активен» в постоянном уведомлении (шторка). */
    private fun refreshForegroundNotification() {
        ensureChannel()
        try {
            applyForegroundNotification(buildNotification())
        } catch (e: Throwable) {
            Log.w(TAG, "refreshForegroundNotification", e)
        }
    }

    /** nativeStart ждёт bind SOCKS в Rust — не блокируем main thread (ANR). */
    private fun enqueueBootstrapWorker(baseJson: String) {
        clearLastConnectError()
        // «Отключить → сразу подключить»: разбор прошлой сессии (ACTION_STOP) может ещё идти.
        // Параллельный старт либо получал "already running" и молча ничего не поднимал, либо
        // его свежего клиента убивал `nativeStop` того разбора (он берёт nativeLifecycleLock
        // уже после tun2socks). Поэтому сначала дожидаемся разбора.
        val priorTeardown = teardownThread
        // Новая сессия: если её потом снесёт система, onDestroy обязан разобрать стек сам.
        tunnelTeardownDoneBeforeDestroy = false
        val worker =
            Thread(
                {
                    val self = Thread.currentThread()
                    try {
                        if (priorTeardown != null && priorTeardown.isAlive) {
                            Log.i(TAG, "worker: waiting for previous teardown before nativeStart")
                            try {
                                priorTeardown.join(TEARDOWN_WAIT_BEFORE_START_MS)
                            } catch (_: InterruptedException) {
                            }
                        }
                        if (stopRequested) {
                            Log.i(TAG, "worker: stop requested before nativeStart — skip bootstrap")
                            return@Thread
                        }
                        // Invite decode + session SOCKS auth may go through JNI; never on main.
                        val sessionJson = configJsonWithSessionSocksAuth(baseJson)
                        Log.i(TAG, "worker: nativeStart begin ${configFingerprint(sessionJson)}")
                        val err = try {
                            synchronized(nativeLifecycleLock) {
                                BibaNative.nativeStart(sessionJson)
                            }
                        } catch (e: Throwable) {
                            Log.e(TAG, "native start", e)
                            e.message ?: e.javaClass.simpleName
                        }
                        if (err != null) {
                            if (err.contains(ERR_ALREADY_RUNNING, ignoreCase = true)) {
                                Log.w(TAG, "nativeStart: $err — оставляем сервис как есть")
                                return@Thread
                            }
                            setLastConnectError(err)
                            setTunnelActive(false)
                            mainHandler.post {
                                android.widget.Toast.makeText(
                                    applicationContext,
                                    err,
                                    android.widget.Toast.LENGTH_LONG,
                                ).show()
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                stopSelf()
                            }
                            return@Thread
                        }

                        // «Отмена» во время nativeStart (до 20 с): не поднимаем TUN поверх
                        // уже запрошенной остановки — иначе туннель «оживал» после ACTION_STOP.
                        if (stopRequested) {
                            Log.i(TAG, "worker: stop requested during nativeStart — undo")
                            synchronized(nativeLifecycleLock) {
                                BibaNative.nativeStop()
                            }
                            return@Thread
                        }
                        Log.i(TAG, "worker: nativeStart OK — startVpnTunnel")
                        if (!startVpnTunnel(tun2socksProxyFromSessionJson(sessionJson), sessionJson)) {
                            Log.e(TAG, "startVpnTunnel returned false — nativeStop + stopSelf")
                            setLastConnectError("vpn_tunnel_start_failed")
                            setTunnelActive(false)
                            synchronized(nativeLifecycleLock) {
                                BibaNative.nativeStop()
                            }
                            mainHandler.post {
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                stopSelf()
                            }
                            return@Thread
                        }
                        if (stopRequested) {
                            Log.i(TAG, "worker: stop requested during TUN start — undo")
                            stopTunnelAndNative()
                        }
                    } catch (e: Throwable) {
                        setLastConnectError(e.message ?: e.javaClass.simpleName)
                        setTunnelActive(false)
                        Log.e(TAG, "vpn start thread", e)
                        mainHandler.post {
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                    } finally {
                        synchronized(connectThreadLock) {
                            if (connectBootstrapThread === self) {
                                connectBootstrapThread = null
                            }
                        }
                    }
                },
                "biba-vpn-start",
            )
        synchronized(connectThreadLock) {
            connectBootstrapThread = worker
        }
        worker.start()
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onDestroy() {
        // Tell any in-flight bootstrap/restart worker not to bring a new session up on a
        // destroyed service (it would otherwise start TUN after our teardown below).
        cancelRestarts()
        runCatching { connectivityManager?.unregisterNetworkCallback(physicalNetworkCallback) }
        runCatching { unregisterReceiver(screenOnOffReceiver) }
        if (VpnProtect.vpn === this) {
            VpnProtect.vpn = null
        }
        if (!tunnelTeardownDoneBeforeDestroy) {
            // Страховка: разбор не начинали (сервис снят системой, а не через STOP).
            // Раньше здесь синхронно звали stopTunnelAndNative: join tun2socks (до 8 с) +
            // nativeStop (до 5 с) на главном потоке — ANR при отключении. Запускаем тот же
            // воркер и ждём его лишь ограниченно; если процесс переживёт onDestroy, daemon-поток
            // доведёт nativeStop сам.
            enqueueTeardownWorker("onDestroy")
        }
        // Разбор идёт в воркере: ждём его недолго, иначе daemon-поток убьют вместе с
        // процессом на середине nativeStop.
        teardownThread?.let { t ->
            try {
                t.join(DESTROY_TEARDOWN_WAIT_MS)
            } catch (_: InterruptedException) {
            }
        }
        super.onDestroy()
    }

    /** @param proxyUrl полный URL для tun2socks, например `socks5://user:pass@127.0.0.1:1080`. */
    private fun startVpnTunnel(proxyUrl: String, sessionJson: String): Boolean {
        synchronized(tunLock) {
            stopTun2socksOnly()
            // MTU ниже 1500: запас под Encapsulation (TUN → SOCKS → WSS); иначе фрагментация/чёрные дыры на LTE.
            val tunMtu = 1400
            val builder = Builder()
                .setSession("BibaVPN")
                .setMtu(tunMtu)
                .addAddress(VPN_LOCAL_IP, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")
            builder.addDisallowedApplication(packageName)
            builder.applySplitTunnelBypasses()
            // Domain presets: enforced in the tunnel client (DNS map + TLS SNI peek), not excludeRoute.
            // Не добавляем ::/0: у многих сборок tun2socks UDP/IPv6 через TUN неполный — тогда AAAA/DNS v6 «висят».

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                runCatching {
                    physicalInternetNetwork(connectivityManager)?.let { n ->
                        builder.setUnderlyingNetworks(arrayOf(n))
                    }
                }.onFailure { e ->
                    Log.w(TAG, "Builder.setUnderlyingNetworks skipped: ${e.message}")
                }
            }

            val pfd: ParcelFileDescriptor = builder.establish() ?: run {
                Log.e(TAG, "VpnService.Builder.establish() returned null")
                return false
            }

            val javaOwnedTun = try {
                ParcelFileDescriptor.dup(pfd.fileDescriptor)
            } catch (e: Exception) {
                Log.e(TAG, "dup(tun fd)", e)
                pfd.close()
                return false
            }

            val fd = try {
                val engineTun = ParcelFileDescriptor.dup(pfd.fileDescriptor)
                val detached = engineTun.detachFd()
                pfd.close()
                detached
            } catch (e: Exception) {
                Log.e(TAG, "detachFd(engine tun)", e)
                javaOwnedTun.close()
                pfd.close()
                return false
            }
            val session = tun2socksLifecycle.newSession() ?: run {
                Log.e(TAG, "tun2socks: previous native start/stop has not finished")
                runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                javaOwnedTun.close()
                return false
            }
            tun2socksSession = session
            runCatching { tunParcelOrphan?.close() }
            tunParcelOrphan = javaOwnedTun

            val proxy = proxyUrl.trim()
            val startLatch = CountDownLatch(1)
            val startErr = AtomicReference<String?>(null)
            tun2socksThread = Thread(
                {
                    try {
                        val started = tun2socksLifecycle.start(
                            session,
                            startEngine = {
                                val key = Key()
                                key.setDevice("fd://$fd")
                                key.setProxy(proxy)
                                key.setMTU(tunMtu.toLong())
                                // Последним setter'ом: некоторые gomobile-биндинги сбрасывают поля.
                                key.setLogLevel("info")
                                Log.i(TAG, "tun2socks Key.logLevel=${key.logLevel}")
                                Engine.insert(key)
                                Engine.start()
                            },
                            closeUnstarted = { ParcelFileDescriptor.adoptFd(fd).close() },
                        )
                        if (!started) startErr.set("tun2socks start cancelled")
                    } catch (e: Throwable) {
                        Log.e(TAG, "tun2socks", e)
                        startErr.set(e.message ?: e.javaClass.simpleName)
                    } finally {
                        startLatch.countDown()
                    }
                },
                "biba-tun2socks",
            ).also { it.start() }

            val ok =
                try {
                    startLatch.await(25, TimeUnit.SECONDS)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    Log.w(TAG, "tun2socks: await interrupted — останавливаем")
                    false
                }
            if (!ok) {
                Log.e(TAG, "tun2socks: Engine.start timeout (${25}s) — останавливаем")
                // Keep the native engine reserved until this worker finishes its cancelled start.
                tun2socksThread?.interrupt()
                stopTun2socksOnly()
                return false
            }
            startErr.get()?.let { err ->
                Log.e(TAG, "tun2socks failed: $err")
                stopTun2socksOnly()
                return false
            }
            if (stopRequested || !tun2socksLifecycle.isRunning(session)) {
                stopTun2socksOnly()
                return false
            }
            // Publish only from the waiting owner. A timed-out worker cannot revive a later tunnel.
            try {
                acquireTunnelWakeLock()
                activeSessionJson = sessionJson
                setTunnelActive(true)
                allowScreenOnStackRestart = true
                mainHandler.post {
                    if (!tun2socksLifecycle.isRunning(session)) return@post
                    refreshForegroundNotification()
                    val cm = connectivityManager ?: return@post
                    val und = physicalInternetNetwork(cm) ?: return@post
                    applyUnderlyingNetworks(arrayOf(und))
                    synchronized(networkTrackingLock) {
                        lastPhysicalNetworkForRestart = und
                        physicalNetworkLost = false
                    }
                }
            } catch (e: Throwable) {
                Log.e(TAG, "tun2socks activation", e)
                stopTun2socksOnly()
                return false
            }
            Log.i(TAG, "VPN up, tun2socks -> ${proxyUrlForLog(proxy)}")
            return true
        }
    }

    /**
     * Трафик выбранных приложений не идёт в TUN (прямой IP), если включено в настройках.
     * Нет пакета на устройстве — [addDisallowedApplication] бросает, игнорируем.
     */
    private fun Builder.applySplitTunnelBypasses() {
        if (!isSplitTunnelEnabled(this@BibaVpnService)) return
        val selected = getSplitTunnelSelectedPackages(this@BibaVpnService)
        for (pkg in selected) {
            if (pkg == packageName) continue
            runCatching { addDisallowedApplication(pkg) }.onFailure { e ->
                Log.d(TAG, "split tunnel: не добавлен $pkg (${e.message})")
            }
        }
    }

    /**
     * Домены из preset API → IPv4 excludeRoute (API 33+). Трафик к этим IP не идёт в TUN.
     * IP фиксируются при подключении; после смены CDN переподключите VPN.
     */
    private fun Builder.applySplitTunnelDomainBypasses() {
        if (!isSplitTunnelEnabled(this@BibaVpnService)) return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            Log.i(
                TAG,
                "split tunnel domains: excludeRoute requires Android 13+ (API ${Build.VERSION.SDK_INT}); use per-app bypass",
            )
            return
        }
        val hosts = normalizeBypassHosts(getSplitTunnelBypassDomains(this@BibaVpnService))
        if (hosts.isEmpty()) return

        val seenIps = LinkedHashSet<String>()
        var excludeCount = 0
        for (host in hosts) {
            if (excludeCount >= MAX_DOMAIN_ROUTE_EXCLUSIONS) {
                Log.w(TAG, "split tunnel domains: cap $MAX_DOMAIN_ROUTE_EXCLUSIONS excludeRoute(s)")
                break
            }
            val addrs =
                runCatching { InetAddress.getAllByName(host) }.getOrElse { e ->
                    Log.w(TAG, "split tunnel: resolve $host failed: ${e.message}")
                    return@getOrElse emptyArray()
                }
            for (addr in addrs) {
                if (excludeCount >= MAX_DOMAIN_ROUTE_EXCLUSIONS) break
                if (addr !is Inet4Address) continue
                val ip = addr.hostAddress ?: continue
                if (!seenIps.add(ip)) continue
                runCatching {
                    excludeRoute(IpPrefix(addr, 32))
                }.onSuccess {
                    excludeCount++
                    Log.i(TAG, "split tunnel: excludeRoute $ip/32 ($host)")
                }.onFailure { e ->
                    Log.w(TAG, "split tunnel: excludeRoute $ip failed: ${e.message}")
                }
            }
        }
        Log.i(
            TAG,
            "split tunnel domains: $excludeCount excludeRoute(s) from ${hosts.size} host(s)",
        )
    }

    private fun normalizeBypassHosts(raw: Set<String>): List<String> {
        val out = LinkedHashSet<String>()
        for (entry in raw) {
            var s = entry.trim().lowercase()
            if (s.isEmpty()) continue
            if (s.startsWith("http://")) s = s.removePrefix("http://")
            if (s.startsWith("https://")) s = s.removePrefix("https://")
            s = s.substringBefore('/').substringBefore(':')
            if (s.startsWith("*.")) s = s.removePrefix("*.")
            if (s.isEmpty() || s == "localhost") continue
            out.add(s)
        }
        return out.toList()
    }

    /**
     * Завершение сервиса после разбора стека — только если за это время не пришёл новый старт.
     *
     * Разбор идёт секундами (join tun2socks, `nativeStop`). «Отключить → сразу подключить»
     * успевает
     * прислать новый `onStartCommand`, и безусловный `stopSelf()` уничтожал сервис прямо под
     * новой сессией: `onDestroy` обнулял [VpnProtect.vpn], снималось FGS-уведомление, а
     * bootstrap-воркер продолжал на мёртвом сервисе. Новый старт сбрасывает [stopRequested];
     * оба колбэка идут на главном потоке, поэтому проверка без гонки.
     */
    private fun stopServiceUnlessRestarted(reason: String) {
        if (!stopRequested) {
            Log.i(TAG, "$reason: teardown done, newer start pending — keep service running")
            return
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun cancelRestarts() {
        restartSession.stop()
        allowScreenOnStackRestart = false
        synchronized(networkTrackingLock) { handover.cancel() }
        networkRestartHandler.removeCallbacks(networkRestartRunnable)
    }

    /**
     * Разбор стека вне главного потока.
     *
     * [stopTunnelAndNative] блокирует надолго: `tunLock` может держать воркер перезапуска,
     * ожидающий `Engine.start` до 25 с, затем идут `Engine.stop` + `join(8000)` у потока
     * tun2socks и `nativeStop` (join клиентского потока, ограничен 5 с в JNI). На главном
     * потоке это ANR — то же самое, из-за чего [enqueueBootstrapWorker] уже уносит
     * `nativeStart` в отдельный поток.
     *
     * Флаг [tunnelTeardownDoneBeforeDestroy] и `setTunnelActive(false)` ставим сразу, до
     * ухода в воркер: тогда [onDestroy] не начнёт второй разбор, а триггеры перезапуска
     * (SCREEN_ON / USER_PRESENT / смена сети) сразу видят неактивный туннель.
     *
     * @param onDone выполняется на главном потоке после завершения разбора.
     */
    private fun enqueueTeardownWorker(reason: String, onDone: (() -> Unit)? = null) {
        cancelRestarts()
        if (teardownInProgress) {
            Log.i(TAG, "$reason: teardown already in progress")
            return
        }
        teardownInProgress = true
        tunnelTeardownDoneBeforeDestroy = true
        setTunnelActive(false)
        Thread(
            {
                try {
                    Log.i(TAG, "$reason: teardown begin (worker)")
                    stopTunnelAndNative()
                    Log.i(TAG, "$reason: teardown done")
                } catch (e: Throwable) {
                    Log.e(TAG, "$reason: teardown", e)
                } finally {
                    teardownThread = null
                    mainHandler.post {
                        teardownInProgress = false
                        onDone?.invoke()
                    }
                }
            },
            "biba-teardown",
        ).also {
            it.isDaemon = true
            teardownThread = it
            it.start()
        }
    }

    private fun acquireTunnelWakeLock() {
        releaseTunnelWakeLock()
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        tunnelWakeLock = pm.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "$packageName:biba-tunnel",
        ).apply {
            setReferenceCounted(false)
            acquire()
        }
        Log.i(TAG, "PARTIAL_WAKE_LOCK acquired for VPN tunnel")
    }

    private fun releaseTunnelWakeLock() {
        runCatching {
            tunnelWakeLock?.let { wl ->
                if (wl.isHeld) wl.release()
            }
        }
        tunnelWakeLock = null
    }

    private fun stopTun2socksOnly() {
        setTunnelActive(false)
        activeSessionJson = null
        synchronized(networkTrackingLock) {
            lastPhysicalNetworkForRestart = null
            physicalNetworkLost = false
            handover.cancel()
        }
        networkRestartHandler.removeCallbacks(networkRestartRunnable)
        allowScreenOnStackRestart = false
        releaseTunnelWakeLock()
        tun2socksSession?.let { session ->
            tun2socksSession = null
            runCatching { tun2socksLifecycle.stop(session) }
                .onFailure { e -> Log.e(TAG, "tun2socks stop", e) }
        }
        tun2socksThread?.let { t ->
            try {
                t.join(8000)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        tun2socksThread = null
        synchronized(tunLock) {
            runCatching { tunParcelOrphan?.close() }
            tunParcelOrphan = null
        }
    }

    private fun stopTunnelAndNative() {
        synchronized(tunLock) {
            stopTun2socksOnly()
        }
        synchronized(nativeLifecycleLock) {
            BibaNative.nativeStop()
        }
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val mgr = getSystemService(NotificationManager::class.java) ?: return
        val ch = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_LOW,
        )
        mgr.createNotificationChannel(ch)
    }

    private fun buildNotification(): Notification {
        val tunnelUp = Companion.isTunnelActive
        val titleRes =
            if (tunnelUp) R.string.notification_title else R.string.notification_title_connecting
        val textRes =
            if (tunnelUp) R.string.notification_text else R.string.notification_text_connecting
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, BibaVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
        )
        val enable = PendingIntent.getService(
            this,
            2,
            Intent(this, BibaVpnService::class.java).setAction(ACTION_ENABLE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(getString(titleRes))
            .setContentText(getString(textRes))
            .setContentIntent(openApp)
            .addAction(0, getString(R.string.notification_action_disable), stop)
            .addAction(0, getString(R.string.notification_action_enable), enable)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun loadSavedConfigJson(): String? =
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_LAST_JSON, null)

    private val socksRandom = SecureRandom()

    private fun randomSocksCredential(length: Int): String {
        val alphabet = ('a'..'z') + ('A'..'Z') + ('0'..'9')
        return buildString(length) {
            repeat(length) { append(alphabet[socksRandom.nextInt(alphabet.size)]) }
        }
    }

    /**
     * Случайный логин/пароль для локального SOCKS5 на эту сессию (Rust listener + tun2socks).
     * В хранилище профиля не попадает.
     */
    private fun configJsonWithSessionSocksAuth(baseJson: String): String {
        val o = JSONObject(baseJson)
        o.remove("socks_auth_user")
        o.remove("socks_auth_password")
        o.put("socks_auth_user", randomSocksCredential(16))
        o.put("socks_auth_password", randomSocksCredential(24))
        applyInviteProtoDomainFallback(o)
        applyLegacyPadModeForBundledNative(o)
        capWsParallelForUdpMux(o)
        return o.toString()
    }

    /**
     * UDP mux поднимает отдельный полный TLS+WSS поверх уже существующих параллельных mux-сессий ([ws_parallel] до 4).
     * Суммарно получается много одновременных TLS к одному хосту; часть сетей/CDN закрывает лишние с `unexpected-eof`,
     * после чего не работает DNS (UDP) и «интернета нет» при живом TCP.
     */
    private fun capWsParallelForUdpMux(o: JSONObject) {
        if (!o.optBoolean("use_tcp_mux", true)) return
        val cur = o.optInt("ws_parallel", 1).coerceIn(1, 4)
        if (cur > 1) {
            o.put("ws_parallel", 1)
            Log.i(TAG, "config: ws_parallel=1 for this session (was $cur) — extra WSS + UDP mux TLS were failing")
        }
    }

    /**
     * Old invites may omit `proto_domain`, while the server's v3 default is actually `default`.
     * That makes the client fall back to SNI/IP and fail ACK MAC on UDP mux.
     */
    private fun applyInviteProtoDomainFallback(o: JSONObject) {
        if (o.optString("proto_domain", "").trim().isNotEmpty()) return
        val invite = o.optString("from_invite", "").trim()
        val pass = o.optString("invite_passphrase", "")
        if (invite.isBlank() || pass.isBlank()) return

        val decoded =
            runCatching {
                val raw = BibaNative.nativeDecodeInvite(invite, pass)
                JSONObject(raw)
            }.getOrNull()
                ?: return
        if (!decoded.optBoolean("ok")) return

        val invProtoDomain = decoded.optString("proto_domain", "").trim()
        if (invProtoDomain.isNotEmpty()) {
            o.put("proto_domain", invProtoDomain)
            Log.i(TAG, "config: proto_domain taken from invite: $invProtoDomain")
            return
        }

        val proto = o.optInt("proto", decoded.optInt("proto", 3))
        val psk = o.optString("psk", decoded.optString("psk", "")).trim()
        if (proto >= 3 && psk.isNotEmpty()) {
            o.put("proto_domain", "default")
            Log.w(TAG, "config: invite missing proto_domain; falling back to server default 'default'")
        }
    }

    /**
     * В jniLibs может лежать lib без поддержки [pad_mode] `adaptive` (ошибка parse: use random or http-buckets).
     * В Rust top-level `pad_mode` перекрывает значение из invite.
     *
     * Раньше подставляли `random`, из‑за чего UDP mux (DNS) мог отваливаться, если сервер ожидал не random‑паддинг.
     * Для `adaptive` используем `http-buckets` — тот же wire‑формат, другой закон распределения паддинга, обычно ближе к серверу.
     */
    private fun applyLegacyPadModeForBundledNative(o: JSONObject) {
        val current = o.optString("pad_mode", "").trim()
        if (current.equals("adaptive", ignoreCase = true)) {
            o.put("pad_mode", "http-buckets")
            return
        }
        if (current.isNotEmpty()) return

        val invite = o.optString("from_invite", "").trim()
        val pass = o.optString("invite_passphrase", "")
        if (invite.isBlank() || pass.isBlank()) return

        val invPad =
            runCatching {
                val raw = BibaNative.nativeDecodeInvite(invite, pass)
                val j = JSONObject(raw)
                if (!j.optBoolean("ok")) return@runCatching null
                j.optString("pad_mode", "").trim()
            }.getOrNull()
                ?: return

        val legacy =
            when {
                invPad.isEmpty() || invPad.equals("adaptive", ignoreCase = true) -> "http-buckets"
                invPad.equals("random", ignoreCase = true) -> "random"
                invPad.equals("http-buckets", ignoreCase = true) ||
                    invPad.equals("buckets", ignoreCase = true) -> "http-buckets"
                else -> null
            }
        if (legacy != null) o.put("pad_mode", legacy)
    }

    private fun tun2socksProxyFromSessionJson(sessionJson: String): String {
        val o = JSONObject(sessionJson)
        val raw = o.optString("socks_bind", SOCKS_LOCAL).ifBlank { SOCKS_LOCAL }
        val hostPort = raw.removePrefix("socks5://").removePrefix("SOCKS5://")
        val u = o.optString("socks_auth_user", "")
        val p = o.optString("socks_auth_password", "")
        check(u.isNotEmpty() && p.isNotEmpty()) { "session SOCKS auth missing after inject" }
        return "socks5://$u:$p@$hostPort"
    }

    private fun proxyUrlForLog(proxy: String): String {
        val s = proxy.trim()
        val schemeEnd = s.indexOf("://")
        if (schemeEnd < 0) return s
        val scheme = s.substring(0, schemeEnd)
        val rest = s.substring(schemeEnd + 3)
        val at = rest.lastIndexOf('@')
        if (at <= 0) return s
        val host = rest.substring(at + 1)
        return "$scheme://***@$host"
    }

    /** См. [Companion.isScreenOffBatterySaverEnabled]. */
    private fun screenOffBatterySaverEnabled(): Boolean =
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_SCREEN_OFF_BATTERY_SAVER, false)

    companion object {
        // Go Engine is process-global, including across VpnService instances.
        private val tun2socksLifecycle = Tun2socksLifecycle { Engine.stop() }

        /** true после успешного Engine.start() tun2socks; сбрасывается при остановке. */
        @Volatile
        var isTunnelActive: Boolean = false
            private set

        /** Последняя ошибка connect/bootstrap для overlay в Rust snapshot (не активный туннель). */
        @Volatile
        private var lastConnectError: String? = null

        @JvmStatic
        fun lastConnectError(): String? = lastConnectError

        @JvmStatic
        fun clearLastConnectError() {
            lastConnectError = null
        }

        private fun setLastConnectError(msg: String) {
            lastConnectError = msg
        }

        /**
         * Записать ошибку подключения, которая пришла асинхронно (результат диалога
         * разрешения VPN). Rust забирает её из [lastConnectError] в snapshot — так
         * [TauriVpnBridge.requestConnect] может вернуться сразу, не блокируя лупер.
         */
        @JvmStatic
        fun recordConnectError(msg: String) {
            setLastConnectError(msg)
        }

        /** Якорь [SystemClock.elapsedRealtime] в момент [setTunnelActive](true); 0 если туннеля нет. */
        @Volatile
        private var tunnelConnectedSinceElapsed: Long = 0L

        /** Длительность текущей VPN-сессии (устойчиво к смене пользовательских часов). */
        @JvmStatic
        fun tunnelSessionElapsedMillis(): Long {
            if (!isTunnelActive || tunnelConnectedSinceElapsed == 0L) return 0L
            return SystemClock.elapsedRealtime() - tunnelConnectedSinceElapsed
        }

        private fun setTunnelActive(active: Boolean) {
            if (active) {
                isTunnelActive = true
                tunnelConnectedSinceElapsed = SystemClock.elapsedRealtime()
                clearLastConnectError()
            } else {
                isTunnelActive = false
                tunnelConnectedSinceElapsed = 0L
            }
        }

        private const val ERR_ALREADY_RUNNING = "already running"

        /**
         * Сколько bootstrap ждёт незавершённый разбор прошлой сессии: join tun2socks (до 8 с)
         * + `nativeStop` (до 5 с в JNI) с запасом.
         */
        private const val TEARDOWN_WAIT_BEFORE_START_MS = 20_000L

        /** Верхняя граница ожидания разбора в [onDestroy] — ниже порога ANR (~5 с). */
        private const val DESTROY_TEARDOWN_WAIT_MS = 4_000L

        private const val TAG = "BibaVpnService"
        private const val CHANNEL_ID = "bibavpn_proxy"
        private const val NOTIFICATION_ID = 42
        const val ACTION_STOP = "dev.bibavpn.STOP"
        const val ACTION_ENABLE = "dev.bibavpn.ENABLE"
        const val ACTION_SYNC_WAKE_LOCK = "dev.bibavpn.SYNC_WAKE_LOCK"

        /** После выключения «экономии при блокировке» восстановить wake lock, если туннель ещё активен. */
        fun requestSyncWakeLock(ctx: Context) {
            try {
                ctx.startService(
                    Intent(ctx, BibaVpnService::class.java).setAction(ACTION_SYNC_WAKE_LOCK),
                )
            } catch (e: Throwable) {
                // Background start restrictions: the service may already be running/foreground.
                Log.w(TAG, "requestSyncWakeLock: ${e.message}")
            }
        }
        const val EXTRA_CONFIG_JSON = "config_json"
        private const val PREFS = "bibavpn"
        private const val KEY_LAST_JSON = "last_config_json"
        /**
         * Если true: при ACTION_SCREEN_OFF снимаем PARTIAL_WAKE_LOCK, при SCREEN_ON/USER_PRESENT снова берём.
         * Экономит батарею при заблокированном телефоне; VPN и foreground service остаются, но возможны чаще обрывы WSS в Doze.
         */
        private const val KEY_SCREEN_OFF_BATTERY_SAVER = "screen_off_battery_saver"
        /** Конфиг на время [VpnService.prepare] — Activity может быть убита до возврата из системного диалога. */
        private const val KEY_PENDING_AFTER_PREPARE = "pending_after_vpn_prepare"
        private const val KEY_SPLIT_TUNNEL_ENABLED = "split_tunnel_enabled"
        private const val KEY_SPLIT_TUNNEL_PACKAGES = "split_tunnel_packages"
        private const val KEY_SPLIT_TUNNEL_DOMAINS = "split_tunnel_domains"
        /** Лимит excludeRoute при резолве preset-доменов (защита от раздувания VPN config). */
        private const val MAX_DOMAIN_ROUTE_EXCLUSIONS = 128

        /** Раздельный туннель: выбранные приложения в обход VPN (прямой IP). */
        fun isSplitTunnelEnabled(ctx: Context): Boolean =
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(
                KEY_SPLIT_TUNNEL_ENABLED,
                false,
            )

        fun getSplitTunnelSelectedPackages(ctx: Context): Set<String> =
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getStringSet(KEY_SPLIT_TUNNEL_PACKAGES, null)
                ?.toHashSet()
                ?: emptySet()

        fun getSplitTunnelBypassDomains(ctx: Context): Set<String> =
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getStringSet(KEY_SPLIT_TUNNEL_DOMAINS, null)
                ?.toHashSet()
                ?: emptySet()

        fun setSplitTunnelConfig(
            ctx: Context,
            enabled: Boolean,
            packages: Set<String>,
            domains: Set<String> = emptySet(),
        ) {
            val domainSet =
                HashSet(
                    domains.map { it.trim() }.filter { it.isNotEmpty() },
                )
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_SPLIT_TUNNEL_ENABLED, enabled)
                .putStringSet(KEY_SPLIT_TUNNEL_PACKAGES, HashSet(packages))
                .putStringSet(KEY_SPLIT_TUNNEL_DOMAINS, domainSet)
                .apply()
        }

        fun isScreenOffBatterySaverEnabled(ctx: Context): Boolean =
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(
                KEY_SCREEN_OFF_BATTERY_SAVER,
                false,
            )

        fun setScreenOffBatterySaver(
            ctx: Context,
            enabled: Boolean,
        ) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_SCREEN_OFF_BATTERY_SAVER, enabled)
                .apply()
        }

        fun stashPendingConnectJson(ctx: Context, json: String) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_PENDING_AFTER_PREPARE, json)
                .apply()
        }

        fun takePendingConnectJson(ctx: Context): String? {
            val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val v = sp.getString(KEY_PENDING_AFTER_PREPARE, null) ?: return null
            sp.edit().remove(KEY_PENDING_AFTER_PREPARE).apply()
            return v
        }

        fun clearPendingConnectJson(ctx: Context) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .remove(KEY_PENDING_AFTER_PREPARE)
                .apply()
        }

        /** Должен совпадать с настройкой в JSON для native (tun2socks подключается сюда). */
        const val SOCKS_LOCAL = "127.0.0.1:1080"
        private const val VPN_LOCAL_IP = "10.69.0.2"

        fun saveConfig(ctx: Context, json: String) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_LAST_JSON, json)
                .apply()
        }

        fun getLastConfigJson(ctx: Context): String? =
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_LAST_JSON, null)

        fun startWithJson(ctx: Context, json: String) {
            Log.i(TAG, "startWithJson ${configFingerprint(json)}")
            saveConfig(ctx, json)
            val i = Intent(ctx, BibaVpnService::class.java).putExtra(EXTRA_CONFIG_JSON, json)
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(i)
                } else {
                    ctx.startService(i)
                }
            } catch (e: Throwable) {
                // e.g. BackgroundServiceStartNotAllowedException; surface it instead of crashing
                // through the JNI/reflection callback.
                Log.e(TAG, "startWithJson: ${e.message}")
                setLastConnectError(e.message ?: "start_service_failed")
            }
        }

        fun stop(ctx: Context) {
            try {
                ctx.startService(
                    Intent(ctx, BibaVpnService::class.java).setAction(ACTION_STOP),
                )
            } catch (e: Throwable) {
                Log.w(TAG, "stop: ${e.message}")
            }
        }

        /** Длина и короткий отпечаток JSON без вывода содержимого в лог. */
        private fun configFingerprint(json: String): String =
            "len=${json.length} fp=${Integer.toHexString(json.hashCode())}"
    }
}
