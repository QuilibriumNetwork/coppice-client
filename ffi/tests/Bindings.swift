import CryptoKit
import Foundation

private final class Keys:CoppiceKeyProvider {
    var values:[String:Data]=[:]
    let lock=NSLock()
    func read(_ name:String)throws->Data? {lock.lock();defer{lock.unlock()};return values[name].map{Data(SHA256.hash(data:$0))+$0}}
    func compareExchange(_ name:String,expected:Data?,value:Data)throws->Bool {
        lock.lock();defer{lock.unlock()}
        guard values[name].map({Data(SHA256.hash(data:$0))})==expected else{return false}
        values[name]=value;return true
    }
    func delete(_ name:String,expected:Data)throws->Bool {
        lock.lock();defer{lock.unlock()}
        guard let value=values[name],Data(SHA256.hash(data:value))==expected else{return false};values.removeValue(forKey:name);return true
    }
}
private final class Transport:CoppiceByteTransport {
    func exchange(kind:UInt32,route:Data,request:Data)throws->Data {
        var bytes=[UInt8](repeating:0,count:8*1024*1024),length=0
        let status=route.withUnsafeBytes{r in request.withUnsafeBytes{q in coppice_fixture_exchange(kind,r.bindMemory(to:UInt8.self).baseAddress,q.bindMemory(to:UInt8.self).baseAddress,request.count,&bytes,bytes.count,&length)}}
        guard status==1 else{throw CoppiceFailure(status:1,code:"fixture")};return Data(bytes.prefix(length))
    }
}
@main private struct Main {
    static func json(_ data:Data)throws->[String:Any]{try JSONSerialization.jsonObject(with:data) as! [String:Any]}
    static func bytes(_ value:[String:Any])throws->Data{try JSONSerialization.data(withJSONObject:value,options:.sortedKeys)}
    static func call(_ endpoint:CoppiceEndpoint,_ request:[String:Any])throws->[String:Any]{try json(endpoint.call(bytes(request)))["ok"] as! [String:Any]}
    static func main()throws {
        let path=realpath(FileManager.default.temporaryDirectory.path,nil)!
        defer{free(path)}
        let directory=URL(fileURLWithPath:String(cString:path),isDirectory:true).appendingPathComponent(UUID().uuidString,isDirectory:true)
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:directory)}
        var data=[UInt8](repeating:0,count:64*1024),length=0
        precondition(coppice_fixture_setup(&data,data.count,&length)==1)
        let setup=try json(Data(data.prefix(length))),keys=Keys(),transport=Transport()
        func config(_ i:Int,_ create:Bool)throws->Data {
            let mode:[String:Any]
            if create {mode=["kind":"create","bootstrap":setup["bootstrap"]!,"audience":["kind":"group"]]}
            else {mode=["kind":"existing"]}
            return try bytes(["version":1,"path":directory.appendingPathComponent("\(i).sqlite").path,"namespace":"swift-\(i)","server":setup["server"]!,"owner_contact":setup["owner_contact"]!,"mode":mode])
        }
        var endpoints=try (0..<2).map{try CoppiceEndpoint.open(configuration:config($0,true),keys:keys,transport:transport)}
        defer{for e in endpoints{try? e.close()}}
        let members=try endpoints.map{try call($0,["op":"status"])["member"] as! String}
        let plan=try call(endpoints[0],["op":"plan_inventory","members":members])
        let publishers=plan["publishers"] as! [String]
        for publisher in publishers {
            let i=members.firstIndex(of:publisher)!,offers=try endpoints.map{try call($0,["op":"join_request"])["offer"] as! String}
            let deliveries=try call(endpoints[i],["op":"provision_inventory","plan":plan["plan"]!,"offers":offers,"producer":members[0],"tickets":3])["deliveries"] as! [[String:Any]]
            for d in deliveries {let i=members.firstIndex(of:d["recipient"] as! String)!;_ = try call(endpoints[i],["op":"accept_inventory","requests":[d["request"]!]])}
            for e in endpoints{_ = try call(e,["op":"poll"])}
        }
        _ = try call(endpoints[0],["op":"change_members","members":members,"policy":["kind":"all_retained"]])
        _ = try call(endpoints[1],["op":"sync"])
        let first=try call(endpoints[0],["op":"send","sequence":1,"bytes":"68656c6c6f"])["operation"] as! [String:Any]
        try endpoints[0].close();endpoints[0]=try CoppiceEndpoint.open(configuration:config(0,false),keys:keys,transport:transport)
        let retry=try call(endpoints[0],["op":"send","sequence":1,"bytes":"68656c6c6f"])["operation"] as! [String:Any]
        precondition(first["message_id"] as! String == retry["message_id"] as! String)
        _ = try call(endpoints[1],["op":"poll"])
        let messages=try call(endpoints[1],["op":"messages","after":0,"limit":32])["messages"] as! [[String:Any]]
        precondition(messages.count==1 && messages[0]["bytes"] as! String=="68656c6c6f" && messages[0]["sender"] as! String==members[0])
        let era=(try call(endpoints[0],["op":"status"])["era"] as! [String:Any])["sequence"]!
        let recipient=try call(endpoints[1],["op":"join_request"])["offer"]!
        let grant=try call(endpoints[0],["op":"grant_history","recipient":recipient,"first_era":era,"last_era":era])
        _ = try call(endpoints[1],["op":"accept_history","request":grant["request"]!])
        _ = try call(endpoints[1],["op":"read_history","first_era":era,"last_era":era])
        let history=try call(endpoints[1],["op":"messages","after":0,"limit":32])["messages"] as! [[String:Any]]
        precondition(history.contains{($0["historical"] as? Bool)==true && ($0["bytes"] as? String)=="68656c6c6f"})
        let pagedBody="706167656420686973746f7279"
        _ = try call(endpoints[0],["op":"send","sequence":2,"bytes":pagedBody])
        let newOffer=try call(endpoints[1],["op":"join_request"])["offer"]!
        let paged=try call(endpoints[0],["op":"grant_paged_history","sequence":1,"recipient":newOffer,"first_era":era,"last_era":era])
        var invitation=paged
        invitation.removeValue(forKey:"report")
        invitation["op"]="accept_paged_history"
        let accepted=try call(endpoints[1],invitation)["import"] as! [String:Any]
        precondition(accepted["total"] as? Int==2 && accepted["read"] as? Int==0)
        try endpoints[1].close()
        endpoints[1]=try CoppiceEndpoint.open(configuration:config(1,false),keys:keys,transport:transport)
        let read=try call(endpoints[1],["op":"read_paged_history","grant":paged["grant"]!])["import"] as! [String:Any]
        precondition(read["complete"] as? Bool==true)
        let imported=try call(endpoints[1],["op":"messages","after":0,"limit":32])["messages"] as! [[String:Any]]
        precondition(imported.contains{($0["historical"] as? Bool)==true && ($0["bytes"] as? String)==pagedBody})
        _ = try call(endpoints[0],["op":"retire_paged_history_exports","through":1])
        do{_ = try call(endpoints[0],["op":"send","sequence":1,"bytes":"00"]);fatalError("changed retry accepted")}catch let e as CoppiceFailure{precondition(e.code=="conflict")}
        try endpoints[0].close()
        do{_ = try call(endpoints[0],["op":"status"]);fatalError("closed handle accepted")}catch let e as CoppiceFailure{precondition(e.status==2)}
        try endpoints[1].close()
        try checkOwnerBindings(directory:directory,keys:keys,transport:transport)
        print("Swift real C ABI: protected endpoint creation, enrollment, immutable retry, explicit legacy and paged history grants, import after restart, and close PASS")
    }
}
