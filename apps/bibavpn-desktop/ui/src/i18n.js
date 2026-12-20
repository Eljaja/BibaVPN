/** @typedef {"ru" | "en"} Lang */

/** @type {Record<Lang, Record<string, string>>} */
const MESSAGES = {
  ru: {
    mesh_toggle: "biba://mash",
    mesh_swap: "swap-peer",
    mesh_swap_searching: "Поиск…",
    mesh_swap_result: "{peer} · {speed} Мбит/с",
    mesh_swap_error: "Не удалось сменить пир: {error}",
    app_title: "BibaVPN",
    loading: "Загрузка…",
    settings_aria: "Настройки",
    back_aria: "Назад",
    wordmark_alt: "BibaVPN",
    status_disconnected: "Не подключено",
    status_connected: "Подключено",
    status_handshaking: "Подключение…",
    status_reconnecting: "Переподключение…",
    status_via_proxy: "системный прокси",
    cta_connect: "Подключить",
    cta_disconnect: "Отключить",
    cta_cancel: "Отменить",
    server_label: "Сервер",
    warn_server_changed:
      "Адрес сервера изменился. Отключитесь и подключитесь снова.",
    active_server: "Активный сервер: {host}",
    settings_heading: "Настройки",
    group_lang: "Язык интерфейса",
    lang_label: "Язык",
    lang_auto: "Как в системе",
    lang_ru: "Русский",
    lang_en: "English",
    group_biba_key: "Ключ Biba",
    label_invite_uri: "Ключ Biba",
    label_passphrase: "Пароль ключа",
    btn_apply_invite: "Применить ключ",
    btn_refresh_control_plane: "Обновить из кабинета",
    import_confirm_title: "Импорт конфигурации",
    import_confirm_body:
      "Импортировать конфигурацию с «{cp_host}»? VPN-сервер будет {vpn_host}.",
    btn_confirm_import: "Импортировать",
    btn_cancel_import: "Отмена",
    group_connection: "Подключение",
    label_server: "Сервер",
    group_credentials: "Учётные данные",
    label_token: "Токен",
    label_sni: "SNI",
    label_psk: "PSK",
    insecure_tls: "Без проверки TLS (insecure)",
    group_local_ports: "Локальные порты",
    label_http: "HTTP",
    label_socks: "SOCKS",
    hint_socks: "SOCKS: 0 = автоматически HTTP+1",
    more_summary: "Дополнительно",
    group_udp_mux: "UDP mux (пусто = по умолчанию)",
    decoy_interval_s: "decoy interval (с)",
    tls_default: "По умолчанию (rustls)",
    tls_randomized_no_alpn: "Randomized без ALPN",
    display_invite: "Ключ Biba",
    display_dash: "—",
    server_undecided: "Не задан сервер",
    ws_path_ph: "/ws",
    pad_mode_ph: "random / http-buckets",
    ws_headers_ph: "Header: value",
    split_tunnel_title: "Раздельный туннель",
    split_tunnel_presets_summary: "Сервисы и сайты",
    split_tunnel_enable: "Обход VPN для выбранных сервисов",
    split_tunnel_reconnect:
      "Переподключите VPN, чтобы применить изменения.",
    split_tunnel_presets_loading: "Загрузка списков обхода…",
    split_tunnel_api_not_configured:
      "Список сервисов недоступен: API не настроен.",
    split_group_government: "Госуслуги",
    split_group_social: "Мессенджеры и соцсети",
    split_group_banks: "Банки",
    split_group_shops: "Магазины и сервисы",
    split_group_delivery: "Доставка и такси",
    split_group_other: "Прочее",
    split_preset_gosuslugi: "Госуслуги",
    split_preset_max: "MAX",
    split_preset_vk: "ВКонтакте",
    split_preset_tinkoff: "Тинькофф",
    split_preset_sber: "Сбер",
    split_preset_yandex_bank: "Яндекс Банк",
    split_preset_banki: "Банки.ру",
    split_preset_bog: "Банк Грузии (BOG)",
    split_preset_vtb: "ВТБ",
    split_preset_alfa: "Альфа-Банк",
    split_preset_ozon: "Ozon",
    split_preset_yandex_market: "Яндекс Маркет",
    split_preset_steam: "Steam (магазин и клиент)",
    split_preset_yandex_taxi: "Яндекс Такси / Яндекс Go",
    split_preset_yandex_vezet: "Яндекс Везёт",
    split_preset_deliveryclub: "Delivery Club",
    split_preset_yandex_eda: "Яндекс Еда",
    split_preset_yandex_lavka: "Яндекс Лавка",
    split_preset_samokat: "Самокат",
    nav_connect: "Подключение",
    nav_profiles: "Профили",
    nav_settings: "Настройки",
    profile_active: "Активен",
    profile_select: "Выбрать",
    profile_new: "Новый профиль",
    profile_delete: "Удалить",
    profile_remove_failed: "Удалить неработающие ({count})",
    profile_remove_failed_kept: "Подключённый и последний профиль останутся.",
    profile_delete_title: "Удалить профиль?",
    profile_delete_confirm: "Удалить «{name}»?",
    profile_delete_cancel: "Отмена",
    profile_rename: "Имя",
    profile_check_all: "Проверить все профили",
    profile_check_cancel: "Остановить проверку",
    profile_checks_progress: "Проверено {completed} из {total}",
    profile_checks_done: "Проверено {completed} из {total}, работают: {passed}, не работают: {failed}",
    profile_checks_cancelled: "Остановлено, проверено {completed} из {total}",
    profile_checks_cancelling: "Остановка…",
    profile_checks_locked: "Дождитесь завершения проверки профилей, чтобы менять настройки.",
    profile_checks_unavailable: "Не удалось получить состояние проверки.",
    profile_checks_start_failed: "Не удалось начать проверку. Попробуйте ещё раз.",
    profile_check_untested: "Не проверен",
    profile_check_pending: "В очереди",
    profile_check_checking: "Проверяется…",
    profile_check_passed: "Работает",
    profile_check_failed: "Не работает",
    profile_check_cancelled: "Проверка остановлена",
    profile_check_config: "Проверьте настройки и ключ профиля.",
    profile_check_local: "Не удалось запустить локальную проверку.",
    profile_check_tunnel: "Не удалось установить туннель: проверьте доступ, TLS и сервер.",
    profile_check_timeout: "Сервер не установил туннель за 18 секунд.",
    profile_check_response: "Нет ожидаемого ответа сайта через туннель.",
    profile_check_interrupted: "Проверка прервана. Запустите её снова.",
    btn_save: "Сохранить",
    btn_clear: "Скрыть",
    settings_save_failed: "Настройки не сохранены: {error}",
    settings_changed_while_saving:
      "Настройки изменились во время сохранения. Сохраните ещё раз.",
    profile_save_failed: "Профили не сохранены: {error}",
    btn_discard_changes: "Отменить изменения",
    settings_group_profile: "Профиль",
    settings_group_endpoint: "Сервер и доступ",
    settings_group_transport: "Транспорт",
    settings_group_shaping: "Формирование трафика",
    settings_group_udp: "UDP mux",
    settings_group_tls: "TLS и сертификаты",
    settings_group_stealth: "Stealth / desync",
    settings_group_reality: "REALITY",
    settings_group_ws_http: "Заголовки WebSocket",
    settings_group_split: "Раздельный туннель",
    settings_group_platform: "Приложение",
    settings_group_updates: "Обновление приложения",
    btn_check_updates: "Проверить и установить обновление",
    update_hint: "Проверит новую версию, скачает её и перезапустит приложение.",
    update_mobile_hint: "На мобильных устройствах обновление устанавливается через магазин приложений.",
    update_checking: "Проверяем обновления…",
    update_downloading: "Скачиваем версию {version}… {progress}%",
    update_current: "Установлена последняя версия.",
    update_ready: "Версия {version} установлена. Перезапускаем приложение…",
    update_save_failed: "Сначала сохраните настройки, затем повторите обновление.",
    update_failed: "Не удалось обновить приложение: {error}",
    settings_group_ports: "Локальные порты (десктоп)",
    android_split_note:
      "Выбранные сервисы и приложения будут работать без VPN.",
    boring_unavailable: "В этой сборке нет BoringTLS. Настройка не применяется.",
    pin_rustls_only: "pin_cert_pem только для rustls",
    tls_stack_label: "Стек TLS",
    proto_label: "Протокол (proto)",
    proto_domain_label: "proto_domain",
    stealth_profile_label: "stealth_profile",
    decoy_mode_label: "decoy_mode",
    desync_mode_label: "desync_mode",
    tcp_fooling_label: "tcp_fooling",
    tls_fragment_label: "tls_fragment (эксп.)",
    ws_parallel_label: "ws_parallel",
    idle_decoy_label: "idle_decoy_secs",
    fingerprint_label: "fingerprint",
    reality_target_label: "reality_target",
    reality_pk_label: "reality_public_key",
    reality_sid_label: "reality_short_id",
    ws_host_label: "ws_host",
    ws_origin_label: "ws_origin",
    ws_ua_label: "ws_user_agent",
    ws_al_label: "ws_accept_language",
    ws_jmin_label: "ws_jitter_min_ms",
    ws_jmax_label: "ws_jitter_max_ms",
    android_routing_mode_label: "Режим маршрутизации VPN",
    android_routing_system: "Системный VPN",
    android_battery_saver_label: "Экономить заряд при выключенном экране",
    android_packages_label: "Пакеты в обход туннеля",
    android_packages_hint:
      "По одному package name на строку (как в системном Android). Пустой список при включённом обходе означает, что пакеты нужно добавить перед подключением.",
    android_split_pick: "Добавить приложение",
    android_split_added: "Приложения без VPN",
    android_manual_packages_label: "Редактировать список вручную",
    android_manual_packages_hint:
      "Одно имя пакета на строку. Дополняет выбранные сервисы и приложения.",
    connect_stat_latency: "Задержка",
    connect_stat_uptime: "Время подключения",
  },
  en: {
    mesh_toggle: "biba://mash",
    mesh_swap: "swap-peer",
    mesh_swap_searching: "Searching…",
    mesh_swap_result: "{peer} · {speed} Mbps",
    mesh_swap_error: "Could not swap peer: {error}",
    app_title: "BibaVPN",
    loading: "Loading…",
    settings_aria: "Settings",
    back_aria: "Back",
    wordmark_alt: "BibaVPN",
    status_disconnected: "Disconnected",
    status_connected: "Connected",
    status_handshaking: "Connecting…",
    status_reconnecting: "Reconnecting…",
    status_via_proxy: "system proxy",
    cta_connect: "Connect",
    cta_disconnect: "Disconnect",
    cta_cancel: "Cancel",
    server_label: "Server",
    warn_server_changed:
      "Server address changed. Disconnect and connect again.",
    active_server: "Active server: {host}",
    settings_heading: "Settings",
    group_lang: "Interface language",
    lang_label: "Language",
    lang_auto: "System default",
    lang_ru: "Русский",
    lang_en: "English",
    group_biba_key: "Biba key",
    label_invite_uri: "Biba key",
    label_passphrase: "Key password",
    btn_apply_invite: "Apply key",
    btn_refresh_control_plane: "Refresh from portal",
    import_confirm_title: "Import configuration",
    import_confirm_body:
      "Import config from «{cp_host}»? VPN server will be {vpn_host}.",
    btn_confirm_import: "Import",
    btn_cancel_import: "Cancel",
    group_connection: "Connection",
    label_server: "Server",
    group_credentials: "Credentials",
    label_token: "Token",
    label_sni: "SNI",
    label_psk: "PSK",
    insecure_tls: "Disable TLS verification (insecure)",
    group_local_ports: "Local ports",
    label_http: "HTTP",
    label_socks: "SOCKS",
    hint_socks: "SOCKS: 0 = auto HTTP+1",
    more_summary: "Advanced",
    group_udp_mux: "UDP mux (empty = defaults)",
    decoy_interval_s: "decoy interval (s)",
    tls_default: "Default (rustls)",
    tls_randomized_no_alpn: "Randomized without ALPN",
    display_invite: "Biba key",
    display_dash: "—",
    server_undecided: "No server configured",
    ws_path_ph: "/ws",
    pad_mode_ph: "random / http-buckets",
    ws_headers_ph: "Header: value",
    split_tunnel_title: "Split tunneling",
    split_tunnel_presets_summary: "Services & sites",
    split_tunnel_enable: "Bypass VPN for selected services",
    split_tunnel_reconnect:
      "Reconnect the VPN to apply changes.",
    split_tunnel_presets_loading: "Loading bypass lists…",
    split_tunnel_api_not_configured:
      "Service list unavailable: API not configured.",
    split_group_government: "Government",
    split_group_social: "Messengers & social",
    split_group_banks: "Banks",
    split_group_shops: "Shops & services",
    split_group_delivery: "Delivery & taxi",
    split_group_other: "Other",
    split_preset_gosuslugi: "Gosuslugi",
    split_preset_max: "MAX",
    split_preset_vk: "VK",
    split_preset_tinkoff: "Tinkoff",
    split_preset_sber: "Sber",
    split_preset_yandex_bank: "Yandex Bank",
    split_preset_banki: "Banki.ru",
    split_preset_bog: "Bank of Georgia (BOG)",
    split_preset_vtb: "VTB",
    split_preset_alfa: "Alfa-Bank",
    split_preset_ozon: "Ozon",
    split_preset_yandex_market: "Yandex Market",
    split_preset_steam: "Steam (store & client)",
    split_preset_yandex_taxi: "Yandex Taxi / Yandex Go",
    split_preset_yandex_vezet: "Yandex Vezet",
    split_preset_deliveryclub: "Delivery Club",
    split_preset_yandex_eda: "Yandex Eda",
    split_preset_yandex_lavka: "Yandex Lavka",
    split_preset_samokat: "Samokat",
    nav_connect: "Connect",
    nav_profiles: "Profiles",
    nav_settings: "Settings",
    profile_active: "Active",
    profile_select: "Select",
    profile_new: "New profile",
    profile_delete: "Delete",
    profile_remove_failed: "Remove failed profiles ({count})",
    profile_remove_failed_kept: "The connected profile and the last profile are kept.",
    profile_delete_title: "Delete profile?",
    profile_delete_confirm: "Delete “{name}”?",
    profile_delete_cancel: "Cancel",
    profile_rename: "Name",
    profile_check_all: "Check all profiles",
    profile_check_cancel: "Stop checking",
    profile_checks_progress: "Checked {completed} of {total}",
    profile_checks_done: "Checked {completed} of {total}, working: {passed}, failed: {failed}",
    profile_checks_cancelled: "Stopped, checked {completed} of {total}",
    profile_checks_cancelling: "Stopping…",
    profile_checks_locked: "Wait for profile checks to finish before changing settings.",
    profile_checks_unavailable: "Could not load the check status.",
    profile_checks_start_failed: "Could not start checking. Please try again.",
    profile_check_untested: "Not checked",
    profile_check_pending: "Queued",
    profile_check_checking: "Checking…",
    profile_check_passed: "Working",
    profile_check_failed: "Not working",
    profile_check_cancelled: "Check stopped",
    profile_check_config: "Check the profile settings and credentials.",
    profile_check_local: "Could not start the local check.",
    profile_check_tunnel: "Could not establish the tunnel: check access, TLS, and server.",
    profile_check_timeout: "The server did not establish a tunnel within 18 seconds.",
    profile_check_response: "No expected website response through the tunnel.",
    profile_check_interrupted: "Check interrupted. Run it again.",
    btn_save: "Save",
    btn_clear: "Dismiss",
    settings_save_failed: "Settings not saved: {error}",
    settings_changed_while_saving:
      "Settings changed while saving. Save again.",
    profile_save_failed: "Profiles not saved: {error}",
    btn_discard_changes: "Discard changes",
    settings_group_profile: "Profile",
    settings_group_endpoint: "Server and access",
    settings_group_transport: "Transport",
    settings_group_shaping: "Traffic shaping",
    settings_group_udp: "UDP mux",
    settings_group_tls: "TLS and certificates",
    settings_group_stealth: "Stealth / desync",
    settings_group_reality: "REALITY",
    settings_group_ws_http: "WebSocket headers",
    settings_group_split: "Split tunneling",
    settings_group_platform: "App",
    settings_group_updates: "App updates",
    btn_check_updates: "Check for and install update",
    update_hint: "Checks for a new version, downloads it, and restarts the app.",
    update_mobile_hint: "On mobile devices, install updates through the app store.",
    update_checking: "Checking for updates…",
    update_downloading: "Downloading version {version}… {progress}%",
    update_current: "The latest version is installed.",
    update_ready: "Version {version} installed. Restarting the app…",
    update_save_failed: "Save your settings before updating, then try again.",
    update_failed: "Could not update the app: {error}",
    settings_group_ports: "Local ports (desktop)",
    android_split_note:
      "Selected services and apps will connect without VPN.",
    boring_unavailable: "This build has no BoringTLS. The setting does not apply.",
    pin_rustls_only: "pin_cert_pem is rustls-only",
    tls_stack_label: "TLS stack",
    proto_label: "Protocol (proto)",
    proto_domain_label: "proto_domain",
    stealth_profile_label: "stealth_profile",
    decoy_mode_label: "decoy_mode",
    desync_mode_label: "desync_mode",
    tcp_fooling_label: "tcp_fooling",
    tls_fragment_label: "tls_fragment (experimental)",
    ws_parallel_label: "ws_parallel",
    idle_decoy_label: "idle_decoy_secs",
    fingerprint_label: "fingerprint",
    reality_target_label: "reality_target",
    reality_pk_label: "reality_public_key",
    reality_sid_label: "reality_short_id",
    ws_host_label: "ws_host",
    ws_origin_label: "ws_origin",
    ws_ua_label: "ws_user_agent",
    ws_al_label: "ws_accept_language",
    ws_jmin_label: "ws_jitter_min_ms",
    ws_jmax_label: "ws_jitter_max_ms",
    android_routing_mode_label: "VPN routing mode",
    android_routing_system: "System VPN",
    android_battery_saver_label: "Screen-off battery saver",
    android_packages_label: "Per-app bypass (package names)",
    android_packages_hint:
      "One Android package name per line. If bypass is on and the list is empty, add packages before connecting.",
    android_split_pick: "Add app",
    android_split_added: "Apps without VPN",
    android_manual_packages_label: "Edit list manually",
    android_manual_packages_hint:
      "One package name per line. Added to the selected services and apps.",
    connect_stat_latency: "Latency",
    connect_stat_uptime: "Connected for",
  },
};

/** @returns {readonly [string, string][]} value, i18n key or literal label */
export function tlsProfileSpecs() {
  return [
    ["default", "tls_default"],
    ["chrome70", "Chrome 70"],
    ["firefox65", "Firefox 65"],
    ["firefox63", "Firefox 63"],
    ["randomized", "Randomized"],
    ["randomized-alpn", "Randomized + ALPN"],
    ["randomized-no-alpn", "tls_randomized_no_alpn"],
  ];
}

/** @type {Lang} */
let currentLang = resolveLang();

/** @param {unknown} cfg */
export function resolveLang(cfg) {
  const v = String(cfg?.ui_locale ?? "auto").trim().toLowerCase();
  if (v === "en") return "en";
  if (v === "ru") return "ru";
  const nav = (typeof navigator !== "undefined" && navigator.language) || "";
  return nav.toLowerCase().startsWith("ru") ? "ru" : "en";
}

/** @param {unknown} cfg */
export function setLanguageFromCfg(cfg) {
  currentLang = resolveLang(cfg);
  if (typeof document !== "undefined") {
    document.documentElement.lang = currentLang === "en" ? "en" : "ru";
    document.title = t("app_title");
  }
}

/** @param {string} key @param {Record<string, string>} [params] */
export function t(key, params) {
  const table = MESSAGES[currentLang] || MESSAGES.ru;
  let s = table[key] ?? MESSAGES.ru[key] ?? key;
  if (params) {
    for (const [k, val] of Object.entries(params)) {
      s = s.replaceAll(`{${k}}`, val);
    }
  }
  return s;
}

export function getLang() {
  return currentLang;
}

export function applyStaticI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.getAttribute("data-i18n");
    if (k) el.textContent = t(k);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const k = el.getAttribute("data-i18n-placeholder");
    if (!k) return;
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      el.placeholder = t(k);
    }
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    const k = el.getAttribute("data-i18n-aria");
    if (k) el.setAttribute("aria-label", t(k));
  });
  document.querySelectorAll("[data-i18n-alt]").forEach((el) => {
    const k = el.getAttribute("data-i18n-alt");
    if (k && el instanceof HTMLImageElement) el.alt = t(k);
  });
  refreshLangSelectOptions();
}

function refreshLangSelectOptions() {
  const sel = document.getElementById("f-ui_locale");
  if (!(sel instanceof HTMLSelectElement)) return;
  const v = sel.value;
  for (const opt of sel.querySelectorAll("option[data-i18n-opt]")) {
    const k = opt.getAttribute("data-i18n-opt");
    if (k) opt.textContent = t(k);
  }
  if ([...sel.options].some((o) => o.value === v)) sel.value = v;
}

/** TLS profile <option> labels (value stays technical). Legacy DOM helper. */
export function refreshTlsProfileOptions() {
  const sel = document.getElementById("f-tls_profile");
  if (!(sel instanceof HTMLSelectElement)) return;
  const v = sel.value;
  sel.innerHTML = "";
  for (const [value, key] of tlsProfileSpecs()) {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = key.startsWith("tls_") ? t(key) : key;
    sel.appendChild(opt);
  }
  if ([...sel.options].some((o) => o.value === v)) sel.value = v;
}
