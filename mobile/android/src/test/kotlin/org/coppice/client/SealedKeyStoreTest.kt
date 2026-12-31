package org.coppice.client

import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** JVM model: a software master key stands in for Android Keystore; files are a map. */
private class MemoryBackend: SealedKeyStore.Backend {
    var master: SecretKey?=null
    var wrapped: ByteArray?=null
    val values=mutableMapOf<String,ByteArray>()
    var deviceIsLocked=false
    var unwraps=0
    var failWrite=false
    override fun <T> locked(block: () -> T): T = synchronized(this) {block()}
    override fun deviceLocked() = deviceIsLocked
    override fun readWrapped() = wrapped?.clone()
    override fun writeWrapped(bytes: ByteArray) {wrapped=bytes.clone()}
    override fun hasMasterKey() = master!=null
    override fun wrap(plain: ByteArray, create: Boolean): ByteArray {
        if(master==null) {check(create);master=KeyGenerator.getInstance("AES").apply {init(256)}.generateKey()}
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,master);return cipher.iv+cipher.doFinal(plain)
    }
    override fun unwrap(sealed: ByteArray): ByteArray {
        unwraps++
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,master ?: error("no master"),GCMParameterSpec(128,sealed.copyOfRange(0,12)))
        return cipher.doFinal(sealed,12,sealed.size-12)
    }
    override fun readValue(slot: String) = values[slot]?.clone()
    override fun writeValue(slot: String, bytes: ByteArray) {check(!failWrite) {"interrupted before replace"};values[slot]=bytes.clone()}
    override fun deleteValue(slot: String) {values.remove(slot)}
    override fun hasValues() = values.isNotEmpty()
    override fun random(size: Int) = ByteArray(size).also {java.security.SecureRandom().nextBytes(it)}
}

private fun ByteArray.version() = copyOfRange(0,32)
private fun ByteArray.body() = copyOfRange(32,size).toString(Charsets.UTF_8)
private fun fails(block: () -> Unit) {check(runCatching(block).isFailure)}

private fun roundTripsAndCompareExchange() {
    val backend=MemoryBackend();val store=SealedKeyStore(backend)
    check(store.read("a")==null)
    check(store.compareExchange("a",null,"one".toByteArray()))
    val first=store.read("a")!!;check(first.body()=="one")
    check(!store.compareExchange("a",null,"other".toByteArray()))
    check(!store.compareExchange("a",ByteArray(32),"other".toByteArray()))
    check(store.compareExchange("a",first.version(),"two".toByteArray()))
    val second=store.read("a")!!;check(second.body()=="two" && !second.version().contentEquals(first.version()))
    check(!store.compareExchange("a",first.version(),"stale".toByteArray()))
    check(!store.delete("a",first.version()))
    check(store.delete("a",second.version()));check(store.read("a")==null)
    check(store.compareExchange("empty",null,ByteArray(0)));check(store.read("empty")!!.size==32)
    check(store.compareExchange("max",null,ByteArray(4096)));fails {store.compareExchange("big",null,ByteArray(4097))}
    // A write that never replaced the file leaves the previous value.
    val current=store.read("max")!!.version()
    backend.failWrite=true;fails {store.compareExchange("max",current,"lost".toByteArray())};backend.failWrite=false
    check(store.read("max")!!.version().contentEquals(current))
}
private fun sealsBindNameAndVersion() {
    val backend=MemoryBackend();val store=SealedKeyStore(backend)
    check(store.compareExchange("a",null,"secret a".toByteArray()))
    check(store.compareExchange("b",null,"secret b".toByteArray()))
    val slots=backend.values.keys.toList()
    // A file moved to another name does not open there.
    backend.values[slots[1]]=backend.values[slots[0]]!!.clone()
    check(listOf("a","b").count {name -> runCatching {store.read(name)}.isFailure}==1)
    // A file whose version header was edited does not open.
    val edited=backend.values[slots[0]]!!.clone();edited[0]=(edited[0].toInt() xor 1).toByte()
    backend.values[slots[0]]=edited
    check(listOf("a","b").all {name -> runCatching {store.read(name)}.isFailure})
    // Values never contain their plaintext.
    check(backend.values.values.none {it.toString(Charsets.ISO_8859_1).contains("secret")})
}
private fun lostKeysFailClosed() {
    val backend=MemoryBackend();var store=SealedKeyStore(backend)
    check(store.compareExchange("a",null,"one".toByteArray()))
    // A new process without the wrapped data key must not create one over existing values.
    backend.wrapped=null;store=SealedKeyStore(backend)
    fails {store.read("a")};fails {store.compareExchange("b",null,"x".toByteArray())}
    // Nor without the master key.
    val other=MemoryBackend();check(SealedKeyStore(other).compareExchange("a",null,"one".toByteArray()))
    other.master=null;fails {SealedKeyStore(other).read("a")}
}
private fun unwrapsOnceAndForgetsWhenLocked() {
    val backend=MemoryBackend();val store=SealedKeyStore(backend)
    check(store.compareExchange("a",null,"one".toByteArray()))
    val fresh=SealedKeyStore(backend)
    repeat(20) {check(fresh.read("a")!!.body()=="one")}
    check(backend.unwraps==1) {"expected one unwrap, got ${backend.unwraps}"}
    backend.deviceIsLocked=true
    fails {fresh.read("a")};fails {fresh.compareExchange("a",null,"x".toByteArray())}
    backend.deviceIsLocked=false
    check(fresh.read("a")!!.body()=="one")
    check(backend.unwraps==2) {"the data key was not forgotten while locked"}
}
private fun forgetKeyUnwrapsAgainWithoutChangingValues() {
    val backend=MemoryBackend();val store=SealedKeyStore(backend)
    check(store.compareExchange("a",null,"one".toByteArray()))
    val before=store.read("a")!!
    val unwrapsBefore=backend.unwraps
    store.forgetKey()
    val after=store.read("a")!!
    check(backend.unwraps==unwrapsBefore+1) {"expected unwrap after forgetKey, got ${backend.unwraps} vs $unwrapsBefore"}
    check(after.contentEquals(before)) {"stored value changed after forgetKey"}
}
private fun lockingBetweenReadAndWriteChangesNothing() {
    val backend=MemoryBackend();val store=SealedKeyStore(backend)
    check(store.compareExchange("a",null,"one".toByteArray()))
    val before=store.read("a")!!.version()
    backend.deviceIsLocked=true
    check(runCatching {store.compareExchange("a",before,"two".toByteArray())}.exceptionOrNull()?.message=="Device is locked")
    backend.deviceIsLocked=false
    check(store.read("a")!!.version().contentEquals(before))
    store.forgetKey()
    check(store.compareExchange("a",before,"two".toByteArray()));check(store.read("a")!!.body()=="two")
}
fun main() {
    roundTripsAndCompareExchange()
    sealsBindNameAndVersion()
    lostKeysFailClosed()
    unwrapsOnceAndForgetsWhenLocked()
    forgetKeyUnwrapsAgainWithoutChangingValues()
    lockingBetweenReadAndWriteChangesNothing()
    println("SealedKeyStore checks passed")
}
