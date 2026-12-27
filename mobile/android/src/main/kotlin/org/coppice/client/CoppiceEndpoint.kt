package org.coppice.client
import org.json.JSONObject

/** Independent device-only storage. read returns version[32] || value[0..4096].
 * Calls are serialized on one Rust worker, but other processes still require CAS.
 */
interface CoppiceKeyProvider {
    fun read(name:String):ByteArray?
    fun compareExchange(name:String,expected:ByteArray?,value:ByteArray):Boolean
    fun delete(name:String,expected:ByteArray):Boolean
}
/** kind 0 is credential-free delivery; kind 1 is already sealed governance; kind 2 is several of kind 0,
 * only when opened with "together":true (the framing is in coppice_mobile.h).
 * Authenticate the route, enforce a finite deadline, and never reenter the engine.
 */
fun interface CoppiceByteTransport {fun exchange(kind:Int,route:ByteArray,request:ByteArray):ByteArray}
/** Independent policy over a complete private proposal and stored consent.
 * Never wait for UI or reenter the engine. False/throw refuses approval. */
fun interface CoppiceApprovalPolicy {fun authorize(decision:ByteArray):Boolean}
class CoppiceFailure(val status:Int,val code:String):Exception("Coppice: $code")

/** Blocking native API: call off the UI thread. Rust bounds pending calls and
 * serializes each identity. close drains accepted operations and invalidates it.
 * Responses contain private setup/verified plaintext; never log them.
 */
class CoppiceEndpoint internal constructor(private var handle:Long):AutoCloseable {
    private val lock=Any()
    override fun toString()="CoppiceEndpoint([redacted])"
    companion object {
        fun open(configuration:ByteArray,keys:CoppiceKeyProvider,transport:CoppiceByteTransport):CoppiceEndpoint {
            require(configuration.isNotEmpty() && configuration.size<=4*1024*1024)
            return CoppiceEndpoint(CoppiceNative.open(configuration,keys,transport))
        }
    }
    fun call(command:ByteArray):ByteArray {
        require(command.isNotEmpty() && command.size<=4*1024*1024)
        val current=identifier()
        return CoppiceNative.call(current,command)
    }
    internal fun identifier():Long=synchronized(lock){if(handle==0L)throw CoppiceFailure(2,"closed");handle}
    override fun close() {
        val current=synchronized(lock){val current=handle;handle=0;current}
        if(current!=0L)try{CoppiceNative.close(current)}catch(e:CoppiceFailure){
            if(e.status==5)synchronized(lock){if(handle==0L)handle=current}
            throw e
        }
    }
}
private object CoppiceNative {
    init {System.loadLibrary("coppice_mobile_jni")}
    external fun open(configuration:ByteArray,keys:CoppiceKeyProvider,transport:CoppiceByteTransport):Long
    external fun openOwner(configuration:ByteArray,keys:CoppiceKeyProvider,policy:CoppiceApprovalPolicy):Long
    external fun openBootstrap(configuration:ByteArray,keys:CoppiceKeyProvider):Long
    external fun openAccount(configuration:ByteArray,keys:CoppiceKeyProvider):Long
    external fun openRecords(configuration:ByteArray,keys:CoppiceKeyProvider):Long
    external fun accountRequest(handle:Long,metadata:ByteArray,body:ByteArray):ByteArray
    external fun identity(command:ByteArray):ByteArray
    external fun call(handle:Long,command:ByteArray):ByteArray
    external fun ownerRpc(handle:Long,frame:ByteArray):ByteArray
    external fun close(handle:Long)
}

/** Independent member-held signing log. No snapshot/seed recovery/export API.
 * Call off the UI thread and close explicitly; GC does not release Rust handles. */
class CoppiceOwner private constructor(private val endpoint:CoppiceEndpoint):AutoCloseable {
    /** Processes only sealed network frames on this owner worker. */
    fun handleSealed(frame:ByteArray):ByteArray {
        require(frame.isNotEmpty() && frame.size<=8*1024*1024)
        return CoppiceNative.ownerRpc(endpoint.identifier(),frame)
    }
    override fun toString()="CoppiceOwner([redacted])"
    companion object {
        fun open(configuration:ByteArray,keys:CoppiceKeyProvider,policy:CoppiceApprovalPolicy):CoppiceOwner {
            require(configuration.isNotEmpty() && configuration.size<=4*1024*1024)
            return CoppiceOwner(CoppiceEndpoint(CoppiceNative.openOwner(configuration,keys,policy)))
        }
    }
    fun call(command:ByteArray)=endpoint.call(command)
    override fun close()=endpoint.close()
    /** Bind a one-way internal sealed route. Rust verifies group/anchor/route. */
    fun openEndpoint(configuration:ByteArray,keys:CoppiceKeyProvider,transport:CoppiceByteTransport):CoppiceEndpoint {
        require(configuration.isNotEmpty() && configuration.size<=4*1024*1024)
        val value=JSONObject(configuration.toString(Charsets.UTF_8))
        require(!value.has("local_owner"))
        value.put("local_owner",endpoint.identifier())
        val bytes=value.toString().toByteArray(Charsets.UTF_8)
        try{return CoppiceEndpoint.open(bytes,keys,transport)}finally{bytes.fill(0)}
    }
}

/** Recipient setup with independently pinned group/owner and protected ephemeral
 * key. Accept imports no membership/history. Retire after durable endpoint creation;
 * close preserves interrupted enrollment. Call off the UI thread, close explicitly. */
class CoppiceBootstrap private constructor(private val endpoint:CoppiceEndpoint):AutoCloseable {
    override fun toString()="CoppiceBootstrap([redacted])"
    companion object {
        fun open(configuration:ByteArray,keys:CoppiceKeyProvider):CoppiceBootstrap {
            require(configuration.isNotEmpty() && configuration.size<=4*1024*1024)
            return CoppiceBootstrap(CoppiceEndpoint(CoppiceNative.openBootstrap(configuration,keys)))
        }
    }
    fun call(command:ByteArray)=endpoint.call(command)
    override fun close()=endpoint.close()
}

/** Protected application-device credentials and monotonic account pins. Private
 * keys never appear in replies; seeds are used only for explicit root operations.
 * Methods block: call off the UI thread and close explicitly. */
class CoppiceAccount private constructor(private val endpoint:CoppiceEndpoint):AutoCloseable {
    override fun toString()="CoppiceAccount([redacted])"
    companion object {
        fun open(configuration:ByteArray,keys:CoppiceKeyProvider):CoppiceAccount {
            require(configuration.isNotEmpty() && configuration.size<=4*1024*1024)
            return CoppiceAccount(CoppiceEndpoint(CoppiceNative.openAccount(configuration,keys)))
        }
    }
    fun call(command:ByteArray)=endpoint.call(command)
    /** Sign exact body bytes (0..8 MiB). Metadata JSON contains statement,
     * method, target and timestamp, without a body or caller-supplied hash. */
    fun request(metadata:ByteArray,body:ByteArray):ByteArray {
        require(metadata.isNotEmpty() && metadata.size<=4*1024*1024 && body.size<=8*1024*1024)
        return CoppiceNative.accountRequest(endpoint.identifier(),metadata,body)
    }
    override fun close()=endpoint.close()
}
/** Stateless public identity derivation/checks, off the UI thread. Verification
 * does not consume nonces or establish discovery freshness. Never log inputs. */
object CoppiceIdentity {
    fun call(command:ByteArray):ByteArray {
        require(command.isNotEmpty() && command.size<=4*1024*1024)
        return CoppiceNative.identity(command)
    }
}

/** Witnessed opaque application records, independent of protocol snapshots.
 * Call off UI, close explicitly, and never back up/clone this device's store. */
class CoppiceRecords private constructor(private val endpoint:CoppiceEndpoint):AutoCloseable {
    override fun toString()="CoppiceRecords([redacted])"
    companion object {
        fun open(configuration:ByteArray,keys:CoppiceKeyProvider):CoppiceRecords {
            require(configuration.isNotEmpty() && configuration.size<=4*1024*1024)
            return CoppiceRecords(CoppiceEndpoint(CoppiceNative.openRecords(configuration,keys)))
        }
    }
    fun call(command:ByteArray)=endpoint.call(command)
    override fun close()=endpoint.close()
}
