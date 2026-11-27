import Foundation

private final class OwnerPolicy:CoppiceApprovalPolicy {
    let lock=NSLock()
    var group="",members=Set<String>(),allowed=false,unavailable=false,reenter=false
    var recipient:String?
    weak var owner:CoppiceOwner?
    func update(_ action:()->Void){lock.lock();defer{lock.unlock()};action()}
    func authorize(_ bytes:Data)throws->Bool {
        lock.lock();defer{lock.unlock()}
        let value=try JSONSerialization.jsonObject(with:bytes) as! [String:Any]
        if unavailable{throw CoppiceFailure(status:1,code:"fixture_policy_unavailable")}
        if reenter {
            reenter=false
            do{try owner!.close();fatalError("callback close accepted")}catch let e as CoppiceFailure{precondition(e.status==5)}
            do{_ = try owner!.call(Data("{\"op\":\"status\"}".utf8));fatalError("callback call accepted")}catch let e as CoppiceFailure{precondition(e.status==5)}
        }
        guard allowed,value["group"] as? String==group else{return false}
        if value["kind"] as? String=="bootstrap" {return recipient != nil && value["recipient"] as? String==recipient && value["expires"] as? Int==100}
        guard let roster=value["members"] as? [String],!roster.isEmpty,Set(roster).isSubset(of:members) else{return false}
        switch value["kind"] as? String {
        case "inventory":
            guard let publisher=value["publisher"] as? String,members.contains(publisher),let producers=value["producers"] as? [String],Set(producers).isSubset(of:members),let scopes=value["scopes"] as? [[String:Any]] else{return false}
            return scopes.allSatisfy{Set($0["holders"] as! [String]).isSubset(of:members) && ($0["tickets"] as! Int)<=3 && ["entry","entropy"].contains($0["purpose"] as! String)}
        case "membership":return Set(roster)==members && (value["policy"] as? [String:Any])?["kind"] as? String=="all_retained"
        default:return false
        }
    }
}
private final class OwnerDelivery:CoppiceByteTransport {
    let inner:CoppiceByteTransport
    init(_ inner:CoppiceByteTransport){self.inner=inner}
    func exchange(kind:UInt32,route:Data,request:Data)throws->Data {
        precondition(kind==0,"local governance escaped to host callback")
        return try inner.exchange(kind:kind,route:route,request:request)
    }
}
func checkOwnerBindings(directory:URL,keys:CoppiceKeyProvider,transport:CoppiceByteTransport)throws {
    let accounts=try BindingAccounts(directory:directory,keys:keys);defer{accounts.close()}
    func encode(_ value:[String:Any])throws->Data{try JSONSerialization.data(withJSONObject:value)}
    func decode(_ data:Data)throws->[String:Any]{(try JSONSerialization.jsonObject(with:data) as! [String:Any])["ok"] as! [String:Any]}
    func call(_ e:CoppiceEndpoint,_ value:[String:Any])throws->[String:Any]{try decode(e.call(encode(value)))}
    func hex(_ text:String)->Data {let chars=Array(text);return Data(stride(from:0,to:chars.count,by:2).map{UInt8(String(chars[$0...$0+1]),radix:16)!})}
    func ownerConfig(_ existing:Bool)throws->Data{try encode(["version":1,"path":directory.appendingPathComponent("owner.sqlite").path,"namespace":"binding-owner","mode":["kind":existing ? "existing":"create"]])}
    let policy=OwnerPolicy(),delivery=OwnerDelivery(transport)
    var owner=try CoppiceOwner.open(configuration:ownerConfig(false),keys:keys,policy:policy)
    defer{try? owner.close()}
    let status=try decode(owner.call(encode(["op":"status"]))),setup=try decode(owner.call(encode(["op":"group_setup"])))
    policy.update{policy.group=status["group"] as! String;policy.owner=owner}
    let service=hex(setup["delivery"] as! String)
    precondition(service.withUnsafeBytes{coppice_fixture_register($0.bindMemory(to:UInt8.self).baseAddress,service.count)}==1)
    func config(_ i:Int,_ existing:Bool,_ accepted:[String:Any]=[:])throws->Data {
        let mode:[String:Any]=existing ? ["kind":"existing"]:["kind":"create","bootstrap":accepted["bootstrap"]!,"audience":accounts.audience()]
        return try encode(["version":1,"path":directory.appendingPathComponent("owner-client-\(i).sqlite").path,"namespace":"owner-client-\(i)","mode":mode,"server":String(repeating:"08",count:32),"owner_contact":accepted["owner_contact"] ?? status["owner_contact"]!])
    }
    func fresh(_ i:Int)throws->CoppiceEndpoint {
        let name="recipient-\(i)"
        func preparation(_ existing:Bool)throws->Data {
            let mode:[String:Any]=existing ? ["kind":"existing"]:["kind":"create","group":status["group"]!,"owner_public_key":status["owner_public_key"]!]
            return try encode(["version":1,"path":directory.appendingPathComponent(name).path,"namespace":name,"mode":mode])
        }
        var recipient=try CoppiceBootstrap.open(configuration:preparation(false),keys:keys)
        defer{try? recipient.close();policy.update{policy.allowed=false;policy.recipient=nil}}
        let request=try decode(recipient.call(encode(["op":"status"])))
        try recipient.close();recipient=try CoppiceBootstrap.open(configuration:preparation(true),keys:keys)
        let resumed=try decode(recipient.call(encode(["op":"status"])))
        precondition(resumed["request"] as! String==request["request"] as! String)
        let issue=try encode(["op":"issue_bootstrap","request":request["request"]!,"expires":100])
        do{_ = try owner.call(issue);fatalError("unapproved bootstrap")}catch is CoppiceFailure{}
        policy.update{policy.allowed=true;policy.recipient=request["recipient"] as? String}
        let invite=try decode(owner.call(issue))["invite"]!
        do{_ = try recipient.call(encode(["op":"accept","invite":invite,"now":100]));fatalError("expired bootstrap")}catch is CoppiceFailure{}
        let accepted=try decode(recipient.call(encode(["op":"accept","invite":invite,"now":99])))
        let endpoint=try owner.openEndpoint(configuration:config(i,false,accepted),keys:keys,transport:delivery)
        _ = try recipient.call(encode(["op":"retire"]))
        try recipient.close();recipient=try CoppiceBootstrap.open(configuration:preparation(true),keys:keys)
        let retired=try decode(recipient.call(encode(["op":"status"])))
        precondition(retired["retired"] as? Bool==true)
        do{_ = try recipient.call(encode(["op":"accept","invite":invite,"now":99]));fatalError("retired bootstrap accepted")}catch is CoppiceFailure{}
        let secret=try keys.read("\(name)/bootstrap-kem");precondition(secret==nil)
        return endpoint
    }
    var clients=try (0..<2).map{try fresh($0)}
    defer{for client in clients{try? client.close()}}
    let members=try clients.map{try call($0,["op":"status"])["member"] as! String}
    policy.update{policy.members=Set(members)}
    let plan=try call(clients[0],["op":"plan_inventory","members":members])
    for (offset,publisher) in (plan["publishers"] as! [String]).enumerated() {
        let i=members.firstIndex(of:publisher)!,offers=try clients.map{try call($0,["op":"join_request"])["offer"] as! String}
        let request:[String:Any]=["op":"provision_inventory","plan":plan["plan"]!,"offers":offers,"producer":members[0],"tickets":3]
        let result:[String:Any]
        if offset==0 {
            policy.update{policy.unavailable=true}
            do{_ = try call(clients[i],request);fatalError("unavailable policy approved") }catch is CoppiceFailure{}
            policy.update{policy.unavailable=false;policy.allowed=true;policy.reenter=true}
            result=try call(clients[i],["op":"resume_inventory"])
        }else{result=try call(clients[i],request)}
        for item in result["deliveries"] as! [[String:Any]] {let i=members.firstIndex(of:item["recipient"] as! String)!;_ = try call(clients[i],["op":"accept_inventory","requests":[item["request"]!]])}
        for client in clients{_ = try call(client,["op":"poll"])}
    }
    for client in clients{try client.close()};try owner.close()
    owner=try CoppiceOwner.open(configuration:ownerConfig(true),keys:keys,policy:policy);policy.update{policy.owner=owner;policy.allowed=false}
    let resumed=try decode(owner.call(encode(["op":"status"])))
    precondition(resumed["owner_public_key"] as! String==status["owner_public_key"] as! String && resumed["route"] as! String==status["route"] as! String)
    clients=try (0..<2).map{try owner.openEndpoint(configuration:config($0,true),keys:keys,transport:delivery)}
    try accounts.observe(clients)
    do{_ = try call(clients[0],["op":"change_members","members":members,"policy":["kind":"all_retained"]]);fatalError("denied membership approved")}catch is CoppiceFailure{}
    policy.update{policy.allowed=true};_ = try call(clients[0],["op":"resume_change"]);_ = try call(clients[1],["op":"sync"])
    let authorization=try accounts.authorization(clients)
    _ = try call(clients[0],["op":"send","sequence":1,"bytes":"6f776e6572","authorization":authorization]);_ = try call(clients[1],["op":"poll"])
    let messages=try call(clients[1],["op":"messages","after":0,"limit":32])["messages"] as! [[String:Any]]
    precondition(messages.contains{($0["bytes"] as? String)=="6f776e6572"})
    try accounts.revokeAndRecover(clients,authorization:authorization)
    try owner.close()
    do{_ = try call(clients[0],["op":"sync"]);fatalError("closed owner accepted")}catch is CoppiceFailure{}
    for client in clients{try client.close()}
    let name="binding-owner/owner-kem",value=try keys.read(name)!
    let deleted=try keys.delete(name,expected:Data(value.prefix(32)));precondition(deleted)
    do{_ = try CoppiceOwner.open(configuration:ownerConfig(true),keys:keys,policy:policy);fatalError("lost owner key regenerated")}catch is CoppiceFailure{}
    print("Swift native owner: recipient-bound bootstrap/restart/expiry/retirement, explicit approvals, policy exceptions, callback reentry refusal, local sealed routing, encrypted messaging and permanent key-loss refusal PASS")
}
