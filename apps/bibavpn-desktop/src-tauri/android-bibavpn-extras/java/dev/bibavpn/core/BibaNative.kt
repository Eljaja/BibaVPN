package dev.bibavpn.core

/**
 * JNI to Rust `bibavpn-jni`: same stack as desktop `bibavpn-client`.
 * @return null on success, or a human-readable error message.
 */
object BibaNative {
    init {
        System.loadLibrary("bibavpn_jni")
    }

    @JvmStatic
    external fun nativeStart(configJson: String): String?

    @JvmStatic
    external fun nativeStop(): String?

    /** Runs on a worker; returns the selected peer and measured download speed as JSON. */
    @JvmStatic
    external fun nativeSwapPeer(endpoint: String): String

    /** JSON: `{ "ok": true, "server", "token", … }` or `{ "ok": false, "error": "…" }`. */
    @JvmStatic
    external fun nativeDecodeInvite(uri: String, passphrase: String): String
}
