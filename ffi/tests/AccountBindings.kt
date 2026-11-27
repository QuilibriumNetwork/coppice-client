package org.coppice.client
import java.nio.file.Path
import org.json.JSONArray
import org.json.JSONObject

private fun obj(vararg p:Pair<String,Any>)=JSONObject(p.toMap())
private fun encoded(v:JSONObject)=v.toString().toByteArray(Charsets.UTF_8)
private fun decoded(bytes:ByteArray):JSONObject {try{return JSONObject(bytes.toString(Charsets.UTF_8)).getJSONObject("ok")}finally{bytes.fill(0)}}
private fun identity(v:JSONObject)=decoded(CoppiceIdentity.call(encoded(v)))

class BindingAccounts(val directory:Path,val keys:CoppiceKeyProvider):AutoCloseable {
    val application="native.fixture.accounts";val deployment="11".repeat(32)
    val accounts=mutableListOf<CoppiceAccount>();val statements=mutableListOf<JSONObject>();val roots=mutableListOf<String>();val devices=mutableListOf<String>()
    init {
        val vector=identity(obj("op" to "derive","application" to "quorum.account.v2","seed" to "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"))
        check(vector.getString("account")=="b900fb0ad27103f96584c2ee45b23033b8e219b8f94992308c81c18047fff6c0")
        for(i in 0..1) {
            roots+=identity(obj("op" to "derive","application" to application,"seed" to seed(i))).getString("account")
            var account=CoppiceAccount.open(config(i,false),keys)
            val initial=call(account,obj("op" to "status"))
            check(initial.getString("account")==roots[i] && !initial.has("protected_account"));devices+=initial.getString("device_id")
            val statement=call(account,obj("op" to "enrollment","seed" to seed(i))).getJSONObject("statement")
            account.close();account=CoppiceAccount.open(config(i,true),keys)
            val resumed=call(account,obj("op" to "status"));check(resumed.getString("device_id")==devices[i] && resumed.getLong("revision")==0L)
            val retry=call(account,obj("op" to "enrollment","seed" to seed(i))).getJSONObject("statement")
            check(identity(obj("op" to "verify_statement","context" to context(i,statement))).getString("digest")==identity(obj("op" to "verify_statement","context" to context(i,retry))).getString("digest"))
            call(account,obj("op" to "observe","statement" to statement));accounts+=account;statements+=statement
        }
        val body="{\"text\":\"café 🌳\"}".toByteArray(Charsets.UTF_8).joinToString(""){"%02x".format(it.toInt() and 255)}
        val command=obj("op" to "request","statement" to statements[0],"method" to "POST","target" to "/profile?q=a%2Fb","body" to body,"timestamp" to 1000)
        val proof=call(accounts[0],command).getJSONObject("proof");val retry=call(accounts[0],command).getJSONObject("proof");check(proof.getString("nonce")!=retry.getString("nonce"))
        val verify=obj("op" to "verify_request","context" to context(0,statements[0]),"proof" to proof,"method" to "POST","target" to "/profile?q=a%2Fb","body" to body,"now" to 1000)
        identity(verify);verify.put("target","/profile?q=a/b")
        try{identity(verify);error("changed URI accepted")}catch(_:CoppiceFailure){}
        val metadata=encoded(obj("statement" to statements[0],"method" to "POST","target" to "/profile?q=a%2Fb","timestamp" to 1000))
        for(bytes in listOf(byteArrayOf(),byteArrayOf(0,-1,-128)+"café 🌳".toByteArray(Charsets.UTF_8))) {
            val signed=decoded(accounts[0].request(metadata,bytes)).getJSONObject("proof")
            identity(obj("op" to "verify_request","context" to context(0,statements[0]),"proof" to signed,"method" to "POST","target" to "/profile?q=a%2Fb","body" to bytes.joinToString(""){"%02x".format(it.toInt() and 255)},"now" to 1000))
        }
        accounts[0].request(metadata,ByteArray(8*1024*1024){-1}).fill(0)
        try{accounts[0].request(metadata,ByteArray(8*1024*1024+1));error("oversize body accepted")}catch(_:IllegalArgumentException){}
    }
    fun seed(i:Int)=(if(i==0)"02" else "03").repeat(64)
    fun config(i:Int,existing:Boolean,suffix:String=""):ByteArray {
        val name="account-$i$suffix"
        return encoded(obj("version" to 1,"path" to directory.resolve(name).toString(),"namespace" to name,"application" to application,"deployment" to deployment,
            "mode" to if(existing)obj("kind" to "existing","account" to roots[i])else obj("kind" to "create","seed" to seed(i))))
    }
    fun context(i:Int,statement:JSONObject)=obj("application" to application,"deployment" to deployment,"account" to roots[i],"statement" to statement)
    fun call(account:CoppiceAccount,request:JSONObject)=decoded(account.call(encoded(request)))
    fun client(endpoint:CoppiceEndpoint,request:JSONObject)=decoded(endpoint.call(encoded(request)))
    fun audience()=obj("kind" to "direct","application" to application,"deployment" to deployment,"accounts" to JSONArray(roots))
    fun observe(clients:List<CoppiceEndpoint>){clients.forEach{c->statements.forEach{client(c,obj("op" to "observe_account","statement" to it))}}}
    fun authorization(clients:List<CoppiceEndpoint>):JSONObject {
        val members=JSONArray()
        for(i in 0..1) {
            val group=client(clients[i],obj("op" to "status")).getString("group");val offer=client(clients[i],obj("op" to "join_request")).getString("offer")
            val binding=call(accounts[i],obj("op" to "bind_group","statement" to statements[i],"group" to group,"offer" to offer)).getJSONObject("binding")
            identity(obj("op" to "verify_binding","context" to context(i,statements[i]),"group" to group,"offer" to offer,"binding" to binding))
            members.put(obj("binding" to binding,"offer" to offer))
        }
        return obj("statements" to JSONArray(statements),"members" to members)
    }
    fun revokeAndRecover(clients:List<CoppiceEndpoint>,authorization:JSONObject) {
        val prior=statements[0]
        val next=call(accounts[0],obj("op" to "change_devices","seed" to seed(0),"previous" to prior,"devices" to JSONArray())).getJSONObject("statement")
        identity(obj("op" to "verify_statement","context" to context(0,next),"previous" to prior))
        call(accounts[0],obj("op" to "observe","statement" to next));statements[0]=next
        accounts[0].close();accounts[0]=CoppiceAccount.open(config(0,true),keys)
        try{call(accounts[0],obj("op" to "observe","statement" to prior));error("account rollback accepted")}catch(_:CoppiceFailure){}
        try{accounts[0].request(encoded(obj("statement" to next,"method" to "GET","target" to "/profile","timestamp" to 1000)),byteArrayOf());error("revoked device signed")}catch(_:CoppiceFailure){}
        observe(clients)
        try{client(clients[0],obj("op" to "send","sequence" to 2,"bytes" to "00","authorization" to authorization));error("revoked authorization sent")}catch(_:CoppiceFailure){}
        client(clients[0],obj("op" to "send","sequence" to 1,"bytes" to "6f776e6572"))
        var recovered=CoppiceAccount.open(config(0,false,"-fresh"),keys)
        try {
            val status=call(recovered,obj("op" to "status"));check(status.getString("account")==roots[0] && status.getString("device_id")!=devices[0])
            call(recovered,obj("op" to "observe","statement" to next))
            val enrolled=call(recovered,obj("op" to "enrollment","seed" to seed(0),"previous" to next)).getJSONObject("statement")
            call(recovered,obj("op" to "observe","statement" to enrolled));call(recovered,obj("op" to "retire"))
            recovered.close();recovered=CoppiceAccount.open(config(0,true,"-fresh"),keys)
            check(call(recovered,obj("op" to "status")).getBoolean("retired"))
            try{call(recovered,obj("op" to "enrollment","seed" to seed(0),"previous" to enrolled));error("retired account signed")}catch(_:CoppiceFailure){}
        }finally{recovered.close()}
        println("Kotlin generic accounts: identity vector, protected enrollment/restart, exact request proofs, checked DM bindings, revocation, immutable retry, fresh-device recovery and retirement PASS")
    }
    override fun close(){accounts.forEach{it.close()}}
}
