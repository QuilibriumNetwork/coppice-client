package org.coppice.client

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** API 28+. Use a stable, application-specific namespace, independent of database backups.
 * JNI retains this instance for the lifetime of the Rust MobileKeyStore. Never recreate a
 * missing store to recover an existing database. Keep the lock directory stable across all
 * processes; there is no disk-key or software-key fallback on Android Keystore failure.
 * See [SealedKeyStore] for the format and what it does and does not protect against.
 */
class CoppiceKeyStore(context: Context, namespace: String):CoppiceKeyProvider {
    companion object {
        /** Explicit whole-account erasure only, after the host closes workers and fences old vaults.
         * Delete the protected key before ciphertext. Normal missing-key recovery never calls this.
         * Also clears the previous per-value layout (v1), which nothing reads any more.
         */
        fun eraseNamespace(context:Context,namespace:String) {
            val backend=AndroidBackend(context.applicationContext,namespace)
            backend.locked { backend.erase() }
        }

        private val stores=Collections.newSetFromMap(WeakHashMap<SealedKeyStore,Boolean>())
        /** Wipes the data keys that the open key stores of this process keep in memory. Call it once the device is locked:
         * a store only notices by itself when it is used again. Nothing stored changes. */
        fun forgetKeys() {
            for(core in synchronized(stores) { stores.toList() }) runCatching { core.forgetKey() }
        }
    }
    private val core=SealedKeyStore(AndroidBackend(context.applicationContext,namespace)).also { synchronized(stores) { stores.add(it) } }
    override fun read(name: String): ByteArray? = core.read(name)
    override fun compareExchange(name: String, expected: ByteArray?, value: ByteArray): Boolean = core.compareExchange(name,expected,value)
    override fun delete(name: String, expected: ByteArray): Boolean = core.delete(name,expected)
}

private class AndroidBackend(private val context: Context, namespace: String): SealedKeyStore.Backend {
    companion object { private val locks=ConcurrentHashMap<String,Any>() }
    private val id: String
    private val master: String
    private val legacyPrefix: String
    private val root: File
    private val keyStore=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val random=SecureRandom()
    init {
        require(namespace.isNotEmpty() && namespace.toByteArray(Charsets.UTF_8).size<=1024)
        id=MessageDigest.getInstance("SHA-256").digest(namespace.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it.toInt() and 255) }
        master="org.coppice.keystore.v2.$id.master"
        legacyPrefix="org.coppice.keystore.v1.$id."
        // Start from the canonical base: Android canonicalizes /data/user/0 to
        // /data/data, and the checks must refuse only links inside this tree.
        root=File(context.noBackupFilesDir.canonicalFile,"coppice-keystore-v2/$id")
        check(root.isDirectory || root.mkdirs())
        check(root.canonicalFile==root.absoluteFile)
        syncDirectory(root.parentFile!!);syncDirectory(root)
    }
    override fun <T> locked(block: () -> T): T = synchronized(locks.computeIfAbsent(root.absolutePath) { Any() }) {
        RandomAccessFile(File(root,"provider.lock"),"rw").use { file -> file.channel.lock().use { block() } }
    }
    override fun deviceLocked() = context.getSystemService(KeyguardManager::class.java).isDeviceLocked
    override fun hasMasterKey() = keyStore.containsAlias(master)
    private fun masterKey(create: Boolean): SecretKey {
        (keyStore.getKey(master,null) as? SecretKey)?.let { return it }
        check(create) { "Independent key is missing" }
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(master,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUnlockedDeviceRequired(true).setRandomizedEncryptionRequired(true).build())
        }.generateKey()
        return keyStore.getKey(master,null) as? SecretKey ?: error("Independent key is missing")
    }
    override fun wrap(plain: ByteArray, create: Boolean): ByteArray {
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,masterKey(create));cipher.updateAAD(master.toByteArray(Charsets.UTF_8))
        check(cipher.iv.size==12)
        return cipher.iv+cipher.doFinal(plain)
    }
    override fun unwrap(sealed: ByteArray): ByteArray {
        check(sealed.size==12+32+16)
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,masterKey(false),GCMParameterSpec(128,sealed.copyOfRange(0,12)))
        cipher.updateAAD(master.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(sealed,12,sealed.size-12)
    }
    private fun file(name: String): File {
        require(name.length<=80 && name.all { it in 'a'..'z' || it in '0'..'9' || it=='.' })
        return File(root,name)
    }
    override fun readWrapped(): ByteArray? = readFile(file("data.key"),60..60)
    override fun writeWrapped(bytes: ByteArray) = writeFile(file("data.key"),bytes)
    override fun readValue(slot: String): ByteArray? = readFile(file("$slot.value"),60..4156)
    override fun writeValue(slot: String, bytes: ByteArray) = writeFile(file("$slot.value"),bytes)
    override fun deleteValue(slot: String) { check(file("$slot.value").delete());syncDirectory(root) }
    override fun hasValues() = (root.listFiles() ?: error("Key directory is unavailable")).any { it.name.endsWith(".value") }
    override fun random(size: Int) = ByteArray(size).also { random.nextBytes(it) }
    fun erase() {
        if(keyStore.containsAlias(master)) keyStore.deleteEntry(master)
        for(alias in keyStore.aliases().toList()) if(alias.startsWith(legacyPrefix)) keyStore.deleteEntry(alias)
        for(file in root.listFiles() ?: emptyArray()) if(file.name!="provider.lock") check(file.delete())
        syncDirectory(root)
        File(context.noBackupFilesDir.canonicalFile,"coppice-keystore/$id").deleteRecursively()
    }
    private fun writeFile(target: File, bytes: ByteArray) {
        val temporary=File.createTempFile("pending-",".tmp",root)
        try {
            FileOutputStream(temporary).use { it.write(bytes);it.fd.sync() }
            Os.rename(temporary.absolutePath,target.absolutePath);syncDirectory(root)
        } finally { temporary.delete() }
    }
    private fun readFile(target: File, sizes: IntRange): ByteArray? {
        if(!target.exists()) return null
        check(target.canonicalFile==target.absoluteFile && target.length() in sizes.first.toLong()..sizes.last.toLong())
        return target.inputStream().use { input ->
            val result=ByteArray(sizes.last+1)
            var count=0
            while(count<result.size) {
                val got=input.read(result,count,result.size-count)
                if(got<0) break
                check(got>0);count+=got
            }
            check(count in sizes);result.copyOf(count)
        }
    }
    private fun syncDirectory(directory: File) {
        val fd=Os.open(directory.absolutePath,OsConstants.O_RDONLY,0)
        try {
            check(OsConstants.S_ISDIR(Os.fstat(fd).st_mode))
            Os.fsync(fd)
        } finally { Os.close(fd) }
    }
}
