package dev.bibavpn

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.view.View
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.doOnAttach

class BibaApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
                if (activity !is TauriActivity) return
                val content = activity.findViewById<View>(android.R.id.content) ?: return
                val left = content.paddingLeft
                val top = content.paddingTop
                val right = content.paddingRight
                val bottom = content.paddingBottom
                val handled = WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime()
                ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
                    val safe = insets.getInsets(handled)
                    view.setPadding(left + safe.left, top + safe.top, right + safe.right, bottom + safe.bottom)
                    WindowInsetsCompat.Builder(insets).setInsets(handled, Insets.NONE).build()
                }
                content.doOnAttach { ViewCompat.requestApplyInsets(it) }
            }

            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        })
    }
}
