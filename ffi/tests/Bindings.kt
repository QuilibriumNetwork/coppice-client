package org.coppice.client
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import org.json.JSONObject
import org.json.JSONArray

private class Keys:CoppiceKeyProvider {
    private val values=mutableMapOf<String,ByteArray>()
    private fun hash(v:ByteArray)=MessageDigest.getInstance("SHA-256").digest(v)
    @Synchronized override fun read(name:String)=values[name]?.let{hash(it)+it}
    @Synchronized override fun compareExchange(name:String,expected:ByteArray?,value:ByteArray):Boolean {
        val old=values[name]?.let(::hash)
        if(if(old==null)expected!=null else expected==null || !old.contentEquals(expected))return false
        values[name]?.fill(0);values[name]=value.copyOf();return true
    }
    @Synchronized override fun delete(name:String,expected:ByteArray):Boolean {
        val old=values[name] ?: return false;if(!hash(old).contentEquals(expected))return false
        values.remove(name)?.fill(0);return true
    }
}
object NativeFixture {
    init{System.loadLibrary("coppice_mobile_jni")}
    external fun setup():ByteArray
    external fun register(config:ByteArray):Boolean
    external fun exchange(kind:Int,route:ByteArray,request:ByteArray):ByteArray
}
private fun obj(vararg pairs:Pair<String,Any>)=JSONObject(pairs.toMap())
private fun call(endpoint:CoppiceEndpoint,vararg pairs:Pair<String,Any>):JSONObject {
    val result=endpoint.call(obj(*pairs).toString().toByteArray());try{return JSONObject(result.toString(Charsets.UTF_8)).getJSONObject("ok")}finally{result.fill(0)}
}
fun main() {
    val directory=Files.createTempDirectory("coppice-jni-",PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))).toRealPath()
    try {
        val setup=JSONObject(NativeFixture.setup().toString(Charsets.UTF_8));val keys=Keys()
        val transport=CoppiceByteTransport{kind,route,request->NativeFixture.exchange(kind,route,request)}
        fun config(i:Int,create:Boolean)=obj("version" to 1,"path" to directory.resolve("$i.sqlite").toString(),"namespace" to "kotlin-$i","server" to setup.getString("server"),"owner_contact" to setup.getString("owner_contact"),"mode" to if(create)obj("kind" to "create","bootstrap" to setup.getString("bootstrap"),"audience" to obj("kind" to "group"))else obj("kind" to "existing")).toString().toByteArray()
        val endpoints=(0..1).map{CoppiceEndpoint.open(config(it,true),keys,transport)}.toMutableList()
        try {
            val members=endpoints.map{call(it,"op" to "status").getString("member")}
            val plan=call(endpoints[0],"op" to "plan_inventory","members" to JSONArray(members))
            val publishers=plan.getJSONArray("publishers")
            for(n in 0 until publishers.length()) {
                val i=members.indexOf(publishers.getString(n));val offers=endpoints.map{call(it,"op" to "join_request").getString("offer")}
                val deliveries=call(endpoints[i],"op" to "provision_inventory","plan" to plan.getString("plan"),"offers" to JSONArray(offers),"producer" to members[0],"tickets" to 3).getJSONArray("deliveries")
                for(d in 0 until deliveries.length()){val item=deliveries.getJSONObject(d);call(endpoints[members.indexOf(item.getString("recipient"))],"op" to "accept_inventory","requests" to JSONArray().put(item.getString("request")))}
                endpoints.forEach{call(it,"op" to "poll")}
            }
            call(endpoints[0],"op" to "change_members","members" to JSONArray(members),"policy" to obj("kind" to "all_retained"))
            call(endpoints[1],"op" to "sync")
            val first=call(endpoints[0],"op" to "send","sequence" to 1,"bytes" to "68656c6c6f").getJSONObject("operation")
            endpoints[0].close();endpoints[0]=CoppiceEndpoint.open(config(0,false),keys,transport)
            val retry=call(endpoints[0],"op" to "send","sequence" to 1,"bytes" to "68656c6c6f").getJSONObject("operation")
            check(first.getString("message_id")==retry.getString("message_id"))
            call(endpoints[1],"op" to "poll")
            val messages=call(endpoints[1],"op" to "messages","after" to 0,"limit" to 32).getJSONArray("messages")
            check(messages.length()==1 && messages.getJSONObject(0).getString("bytes")=="68656c6c6f" && messages.getJSONObject(0).getString("sender")==members[0])
            val era=call(endpoints[0],"op" to "status").getJSONObject("era").getLong("sequence")
            val recipient=call(endpoints[1],"op" to "join_request").getString("offer")
            val grant=call(endpoints[0],"op" to "grant_history","recipient" to recipient,"first_era" to era,"last_era" to era)
            call(endpoints[1],"op" to "accept_history","request" to grant.getString("request"))
            call(endpoints[1],"op" to "read_history","first_era" to era,"last_era" to era)
            val history=call(endpoints[1],"op" to "messages","after" to 0,"limit" to 32).getJSONArray("messages")
            check((0 until history.length()).any{history.getJSONObject(it).getBoolean("historical") && history.getJSONObject(it).getString("bytes")=="68656c6c6f"})
            val pagedBody="706167656420686973746f7279"
            call(endpoints[0],"op" to "send","sequence" to 2,"bytes" to pagedBody)
            val newOffer=call(endpoints[1],"op" to "join_request").getString("offer")
            val paged=call(endpoints[0],"op" to "grant_paged_history","sequence" to 1,"recipient" to newOffer,"first_era" to era,"last_era" to era)
            val accepted=call(endpoints[1],"op" to "accept_paged_history","grant" to paged.getString("grant"),
                "object" to paged.getString("object"),"issuer" to paged.getString("issuer"),"first_era" to era,
                "last_era" to era,"request" to paged.getString("request")).getJSONObject("import")
            check(accepted.getInt("total")==2 && accepted.getInt("read")==0)
            endpoints[1].close()
            endpoints[1]=CoppiceEndpoint.open(config(1,false),keys,transport)
            val read=call(endpoints[1],"op" to "read_paged_history","grant" to paged.getString("grant")).getJSONObject("import")
            check(read.getBoolean("complete"))
            val imported=call(endpoints[1],"op" to "messages","after" to 0,"limit" to 32).getJSONArray("messages")
            check((0 until imported.length()).any{imported.getJSONObject(it).getBoolean("historical") && imported.getJSONObject(it).getString("bytes")==pagedBody})
            call(endpoints[0],"op" to "retire_paged_history_exports","through" to 1)
            try{call(endpoints[0],"op" to "send","sequence" to 1,"bytes" to "00");error("changed retry accepted")}catch(e:CoppiceFailure){check(e.code=="conflict")}
            endpoints[0].close()
            try{call(endpoints[0],"op" to "status");error("closed handle accepted")}catch(e:CoppiceFailure){check(e.status==2)}
            endpoints[1].close()
            checkOwnerBindings(directory,keys,transport)
            println("Kotlin real JNI ABI: protected endpoint creation, enrollment, immutable retry, explicit legacy and paged history grants, import after restart, and close PASS")
        }finally{endpoints.forEach{it.close()}}
    }finally{directory.toFile().deleteRecursively()}
}
