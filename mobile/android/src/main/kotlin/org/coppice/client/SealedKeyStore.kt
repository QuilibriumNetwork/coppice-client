package org.coppice.client

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Platform-independent key store over one wrapped data key.
 *
 * A single OS keystore key (the master key) wraps one random 256-bit data key. The data key
 * is unwrapped once per instance and kept until the device is found locked or [forgetKey]; every value is
 * sealed with it (AES-256-GCM) in its own file, replaced atomically. Reads and writes make no
 * keystore calls after the first unwrap.
 *
 * Each file is `version[32] || nonce[12] || ciphertext`. The seal binds the slot and the
 * version, so a file cannot be moved to another name or have its version edited. The version
 * is a fresh random token per write and is the compare-exchange token returned to the engine.
 *
 * Decided November 25, 2026: there are no per-write keystore markers. Restoring an older copy
 * of these files together with the database is therefore not detected (the previous design
 * refused it at the cost of two keystore key generations per write). Files live in the
 * no-backup directory, so this takes root or forensic access to the app's private storage.
 * Losing the master key or the wrapped data key fails closed; nothing is recreated over
 * existing values.
 */
internal class SealedKeyStore(private val backend: Backend) {
    interface Backend {
        fun <T> locked(block: () -> T): T
        fun deviceLocked(): Boolean
        /** The wrapped data key's file contents, or null. */
        fun readWrapped(): ByteArray?
        fun writeWrapped(bytes: ByteArray)
        /** Seal and open with the master key; creating it is allowed only when [create]. */
        fun wrap(plain: ByteArray, create: Boolean): ByteArray
        fun unwrap(sealed: ByteArray): ByteArray
        fun hasMasterKey(): Boolean
        fun readValue(slot: String): ByteArray?
        fun writeValue(slot: String, bytes: ByteArray)
        fun deleteValue(slot: String)
        fun hasValues(): Boolean
        fun random(size: Int): ByteArray
    }
    private var dataKey: ByteArray? = null

    private fun slot(name: String): String {
        require(name.isNotEmpty() && name.toByteArray(Charsets.UTF_8).size <= 1024 && '\u0000' !in name)
        return MessageDigest.getInstance("SHA-256").digest(name.toByteArray(Charsets.UTF_8)).hex()
    }
    /** Every operation runs under the backend lock and refuses a locked device, wiping the
     * cached data key when it finds one. */
    private fun <T> guarded(block: () -> T): T = backend.locked {
        if (backend.deviceLocked()) {
            forget()
            error("Device is locked")
        }
        block()
    }
    private fun forget() { dataKey?.fill(0); dataKey = null }
    /** Wipes the cached data key, for example when the device locks. The next operation unwraps it again. */
    fun forgetKey() = backend.locked { forget() }
    private fun key(): ByteArray {
        dataKey?.let { return it }
        val wrapped = backend.readWrapped()
        val key = if (wrapped != null) {
            check(backend.hasMasterKey()) { "Independent key is missing" }
            backend.unwrap(wrapped).also { check(it.size == 32) }
        } else {
            // A missing data key with values present means it was lost: fail closed.
            check(!backend.hasValues()) { "Independent key is missing" }
            backend.random(32).also { backend.writeWrapped(backend.wrap(it, create = true)) }
        }
        dataKey = key
        return key
    }
    private fun associated(slot: String, version: ByteArray) =
        "coppice sealed value/1\n$slot\n".toByteArray(Charsets.UTF_8) + version
    private fun seal(slot: String, version: ByteArray, value: ByteArray): ByteArray {
        val nonce = backend.random(12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key(), "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(associated(slot, version))
        return version + nonce + cipher.doFinal(value)
    }
    private fun version(file: ByteArray?): ByteArray? {
        if (file == null) return null
        check(file.size in 32 + 12 + 16..32 + 12 + 16 + 4096) { "Invalid sealed value" }
        return file.copyOfRange(0, 32)
    }
    private fun matches(current: ByteArray?, expected: ByteArray?): Boolean {
        require(expected == null || expected.size == 32)
        return if (current == null || expected == null) current == null && expected == null
            else MessageDigest.isEqual(current, expected)
    }
    /** JNI wire result is version[32] followed by secret. Null means genuinely absent. */
    fun read(name: String): ByteArray? = guarded {
        val slot = slot(name)
        val file = backend.readValue(slot) ?: return@guarded null
        val version = version(file)!!
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key(), "AES"), GCMParameterSpec(128, file.copyOfRange(32, 44)))
        cipher.updateAAD(associated(slot, version))
        val clear = cipher.doFinal(file, 44, file.size - 44)
        try { version + clear } finally { clear.fill(0) }
    }
    fun compareExchange(name: String, expected: ByteArray?, value: ByteArray): Boolean = guarded {
        require(value.size <= 4096)
        val slot = slot(name)
        if (!matches(version(backend.readValue(slot)), expected)) return@guarded false
        backend.writeValue(slot, seal(slot, backend.random(32), value))
        true
    }
    fun delete(name: String, expected: ByteArray): Boolean = guarded {
        require(expected.size == 32)
        val slot = slot(name)
        val current = version(backend.readValue(slot))
        if (current == null || !matches(current, expected)) return@guarded false
        backend.deleteValue(slot)
        true
    }
    private fun ByteArray.hex() = joinToString("") { "%02x".format(it.toInt() and 255) }
}
