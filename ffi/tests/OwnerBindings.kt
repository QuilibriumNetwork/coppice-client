package org.coppice.client
import java.nio.file.Path
import org.json.JSONArray
import org.json.JSONObject

private class OwnerPolicy:CoppiceApprovalPolicy {
    var group="";var members=setOf<String>();var allowed=false;var unavailable=false;var reenter=false
    var owner:CoppiceOwner?=null
    var recipient:String?=null
    @Synchronized fun update(action:OwnerPolicy.()->Unit){action()}
    @Synchronized override fun authorize(decision:ByteArray):Boolean {
        if(unavailable)error("fixture policy unavailable")
        if(reenter) {
            reenter=false
            try{owner!!.close();error("callback close accepted")}catch(e:CoppiceFailure){check(e.status==5)}
            try{owner!!.call("{\"op\":\"status\"}".toByteArray());error("callback call accepted")}catch(e:CoppiceFailure){check(e.status==5)}
        }
        val v=JSONObject(decision.toString(Charsets.UTF_8))
        fun all(a:JSONArray)=a.length()>0 && (0 until a.length()).all{a.getString(it) in members}
        if(!allowed || v.getString("group")!=group)return false
        if(v.getString("kind")=="bootstrap")return recipient!=null && v.getString("recipient")==recipient && v.getLong("expires")==100L
        if(!v.has("members") || !all(v.getJSONArray("members")))return false
        return when(v.getString("kind")) {
            "inventory"->v.getString("publisher") in members && all(v.getJSONArray("producers")) && v.getJSONArray("scopes").let{scopes->
                (0 until scopes.length()).all{val s=scopes.getJSONObject(it);all(s.getJSONArray("holders")) && s.getInt("tickets")<=3 && s.getString("purpose") in listOf("entry","entropy")}}
            "membership"->v.getJSONArray("members").length()==members.size && v.getJSONObject("policy").getString("kind")=="all_retained"
            else->false
        }
    }
}
fun checkOwnerBindings(directory:Path,keys:CoppiceKeyProvider,transport:CoppiceByteTransport) {
    val accounts=BindingAccounts(directory,keys)
    fun obj(vararg p:Pair<String,Any>)=JSONObject(p.toMap())
    fun bytes(v:JSONObject)=v.toString().toByteArray(Charsets.UTF_8)
    fun decoded(b:ByteArray):JSONObject {try{return JSONObject(b.toString(Charsets.UTF_8)).getJSONObject("ok")}finally{b.fill(0)}}
    fun call(c:CoppiceEndpoint,vararg p:Pair<String,Any>)=decoded(c.call(bytes(obj(*p))))
    fun ownerConfig(existing:Boolean)=bytes(obj("version" to 1,"path" to directory.resolve("owner.sqlite").toString(),"namespace" to "binding-owner","mode" to obj("kind" to if(existing)"existing" else "create")))
    val policy=OwnerPolicy();val delivery=CoppiceByteTransport{kind,route,request->check(kind==0){"local governance escaped to host"};transport.exchange(kind,route,request)}
    var owner=CoppiceOwner.open(ownerConfig(false),keys,policy)
    var clients=mutableListOf<CoppiceEndpoint>()
    try {
        val status=decoded(owner.call(bytes(obj("op" to "status"))))
        val setup=decoded(owner.call(bytes(obj("op" to "group_setup"))))
        policy.update{group=status.getString("group");this.owner=owner}
        val service=setup.getString("delivery").chunked(2).map{it.toInt(16).toByte()}.toByteArray()
        check(NativeFixture.register(service));service.fill(0)
        fun config(i:Int,existing:Boolean,accepted:JSONObject?=null)=bytes(obj("version" to 1,"path" to directory.resolve("owner-client-$i.sqlite").toString(),"namespace" to "owner-client-$i",
            "mode" to if(existing)obj("kind" to "existing")else obj("kind" to "create","bootstrap" to accepted!!.getString("bootstrap"),"audience" to accounts.audience()),
            "server" to "08".repeat(32),"owner_contact" to (accepted?:status).getString("owner_contact")))
        fun fresh(i:Int):CoppiceEndpoint {
            val name="recipient-$i"
            fun preparation(existing:Boolean)=bytes(obj("version" to 1,"path" to directory.resolve(name).toString(),"namespace" to name,
                "mode" to if(existing)obj("kind" to "existing")else obj("kind" to "create","group" to status.getString("group"),"owner_public_key" to status.getString("owner_public_key"))))
            var recipient=CoppiceBootstrap.open(preparation(false),keys)
            try {
                val request=decoded(recipient.call(bytes(obj("op" to "status"))))
                recipient.close();recipient=CoppiceBootstrap.open(preparation(true),keys)
                check(decoded(recipient.call(bytes(obj("op" to "status")))).getString("request")==request.getString("request"))
                val issue=bytes(obj("op" to "issue_bootstrap","request" to request.getString("request"),"expires" to 100))
                try{owner.call(issue);error("unapproved bootstrap")}catch(_:CoppiceFailure){}
                policy.update{allowed=true;this.recipient=request.getString("recipient")}
                val invite=decoded(owner.call(issue)).getString("invite")
                try{recipient.call(bytes(obj("op" to "accept","invite" to invite,"now" to 100)));error("expired bootstrap")}catch(_:CoppiceFailure){}
                val accepted=decoded(recipient.call(bytes(obj("op" to "accept","invite" to invite,"now" to 99))))
                val endpoint=owner.openEndpoint(config(i,false,accepted),keys,delivery)
                recipient.call(bytes(obj("op" to "retire")))
                recipient.close();recipient=CoppiceBootstrap.open(preparation(true),keys)
                check(decoded(recipient.call(bytes(obj("op" to "status")))).getBoolean("retired"))
                try{recipient.call(bytes(obj("op" to "accept","invite" to invite,"now" to 99)));error("retired bootstrap accepted")}catch(_:CoppiceFailure){}
                check(keys.read("$name/bootstrap-kem")==null)
                return endpoint
            }finally{recipient.close();policy.update{allowed=false;this.recipient=null}}
        }
        clients=(0..1).map{fresh(it)}.toMutableList()
        val members=clients.map{call(it,"op" to "status").getString("member")};policy.update{this.members=members.toSet()}
        val plan=call(clients[0],"op" to "plan_inventory","members" to JSONArray(members));val publishers=plan.getJSONArray("publishers")
        for(offset in 0 until publishers.length()) {
            val i=members.indexOf(publishers.getString(offset));val offers=clients.map{call(it,"op" to "join_request").getString("offer")}
            val command=bytes(obj("op" to "provision_inventory","plan" to plan.getString("plan"),"offers" to JSONArray(offers),"producer" to members[0],"tickets" to 3))
            val result=if(offset==0) {
                policy.update{unavailable=true}
                try{clients[i].call(command);error("unavailable policy approved")}catch(_:CoppiceFailure){}
                policy.update{unavailable=false;allowed=true;reenter=true}
                call(clients[i],"op" to "resume_inventory")
            }else decoded(clients[i].call(command))
            val deliveries=result.getJSONArray("deliveries")
            for(d in 0 until deliveries.length()){val item=deliveries.getJSONObject(d);call(clients[members.indexOf(item.getString("recipient"))],"op" to "accept_inventory","requests" to JSONArray().put(item.getString("request")))}
            clients.forEach{call(it,"op" to "poll")}
        }
        clients.forEach{it.close()};owner.close()
        owner=CoppiceOwner.open(ownerConfig(true),keys,policy);policy.update{this.owner=owner;allowed=false}
        val resumed=decoded(owner.call(bytes(obj("op" to "status"))))
        check(resumed.getString("owner_public_key")==status.getString("owner_public_key") && resumed.getString("route")==status.getString("route"))
        clients=(0..1).map{owner.openEndpoint(config(it,true),keys,delivery)}.toMutableList()
        accounts.observe(clients)
        try{call(clients[0],"op" to "change_members","members" to JSONArray(members),"policy" to obj("kind" to "all_retained"));error("denied membership approved")}catch(_:CoppiceFailure){}
        policy.update{allowed=true};call(clients[0],"op" to "resume_change");call(clients[1],"op" to "sync")
        val authorization=accounts.authorization(clients)
        call(clients[0],"op" to "send","sequence" to 1,"bytes" to "6f776e6572","authorization" to authorization);call(clients[1],"op" to "poll")
        val messages=call(clients[1],"op" to "messages","after" to 0,"limit" to 32).getJSONArray("messages")
        check((0 until messages.length()).any{messages.getJSONObject(it).getString("bytes")=="6f776e6572"})
        accounts.revokeAndRecover(clients,authorization)
        owner.close()
        try{call(clients[0],"op" to "sync");error("closed owner accepted")}catch(_:CoppiceFailure){}
        clients.forEach{it.close()}
        val name="binding-owner/owner-kem";val value=keys.read(name)!!
        check(keys.delete(name,value.copyOfRange(0,32)));value.fill(0)
        try{CoppiceOwner.open(ownerConfig(true),keys,policy);error("lost owner key regenerated")}catch(_:CoppiceFailure){}
        println("Kotlin native owner: recipient-bound bootstrap/restart/expiry/retirement, explicit approvals, policy exceptions, callback reentry refusal, local sealed routing, encrypted messaging and permanent key-loss refusal PASS")
    }finally{clients.forEach{it.close()};owner.close();policy.update{this.owner=null};accounts.close()}
}
