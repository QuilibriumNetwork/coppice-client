package org.coppice.client

import android.content.Context
import android.system.Os
import java.io.File
import java.security.MessageDigest

/** Location for encrypted SQLite state, separate from the independent Keystore provider.
 * Never place these databases or their sidecars in Auto Backup or device-transfer exports.
 */
object CoppiceStorage {
    fun directory(context: Context, namespace: String): File {
        require(namespace.isNotEmpty() && namespace.toByteArray(Charsets.UTF_8).size<=1024 && '\u0000' !in namespace)
        val name=MessageDigest.getInstance("SHA-256").digest(namespace.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }
        // Android reports app storage under /data/user/0 but canonicalizes it to
        // /data/data, so start from the canonical base. The check below then
        // refuses only a link inside the state tree.
        val directory=File(context.noBackupFilesDir.canonicalFile,"coppice-state/$name")
        check(directory.isDirectory || directory.mkdirs())
        check(directory.canonicalFile==directory.absoluteFile)
        Os.chmod(directory.absolutePath,448) // 0700; required by the exclusive endpoint lease.
        return directory
    }
}
