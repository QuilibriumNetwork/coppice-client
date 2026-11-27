import Foundation

private func encoded(_ value:[String:Any])throws->Data {try JSONSerialization.data(withJSONObject:value,options:.sortedKeys)}
private func decoded(_ data:Data)throws->[String:Any] {(try JSONSerialization.jsonObject(with:data) as! [String:Any])["ok"] as! [String:Any]}
private func identity(_ value:[String:Any])throws->[String:Any] {try decoded(CoppiceIdentity.call(encoded(value)))}

final class BindingAccounts {
    let application="native.fixture.accounts",deployment=String(repeating:"11",count:32)
    let directory:URL,keys:CoppiceKeyProvider
    var accounts:[CoppiceAccount]=[],statements:[[String:Any]]=[],roots:[String]=[],devices:[String]=[]
    init(directory:URL,keys:CoppiceKeyProvider)throws {
        self.directory=directory;self.keys=keys
        let vector=try identity(["op":"derive","application":"quorum.account.v2","seed":"5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"])
        precondition(vector["account"] as! String=="b900fb0ad27103f96584c2ee45b23033b8e219b8f94992308c81c18047fff6c0")
        for i in 0..<2 {
            roots.append(try identity(["op":"derive","application":application,"seed":seed(i)])["account"] as! String)
            var account=try CoppiceAccount.open(configuration:config(i,false),keys:keys)
            let initial=try call(account,["op":"status"])
            precondition(initial["account"] as! String==roots[i] && initial["protected_account"]==nil)
            devices.append(initial["device_id"] as! String)
            let statement=try call(account,["op":"enrollment","seed":seed(i)])["statement"] as! [String:Any]
            try account.close();account=try CoppiceAccount.open(configuration:config(i,true),keys:keys)
            let resumed=try call(account,["op":"status"])
            precondition(resumed["device_id"] as! String==devices[i] && resumed["revision"] as! Int==0)
            let retry=try call(account,["op":"enrollment","seed":seed(i)])["statement"] as! [String:Any]
            let firstDigest=try identity(["op":"verify_statement","context":context(i,statement)])["digest"] as! String
            let retryDigest=try identity(["op":"verify_statement","context":context(i,retry)])["digest"] as! String
            precondition(firstDigest==retryDigest)
            _ = try call(account,["op":"observe","statement":statement])
            accounts.append(account);statements.append(statement)
        }
        let body=Data("{\"text\":\"café 🌳\"}".utf8).map{String(format:"%02x",$0)}.joined()
        let command:[String:Any]=["op":"request","statement":statements[0],"method":"POST","target":"/profile?q=a%2Fb","body":body,"timestamp":1000]
        let proof=try call(accounts[0],command)["proof"] as! [String:Any],retry=try call(accounts[0],command)["proof"] as! [String:Any]
        precondition(proof["nonce"] as! String != retry["nonce"] as! String)
        var verify:[String:Any]=["op":"verify_request","context":context(0,statements[0]),"proof":proof,"method":"POST","target":"/profile?q=a%2Fb","body":body,"now":1000]
        _ = try identity(verify);verify["target"]="/profile?q=a/b"
        do{_ = try identity(verify);fatalError("changed URI accepted")}catch is CoppiceFailure{}
        let metadata=try encoded(["statement":statements[0],"method":"POST","target":"/profile?q=a%2Fb","timestamp":1000])
        for bytes in [Data(),Data([0,255,128])+Data("café 🌳".utf8)] {
            let signed=try decoded(accounts[0].request(metadata:metadata,body:bytes))["proof"]!
            _ = try identity(["op":"verify_request","context":context(0,statements[0]),"proof":signed,"method":"POST","target":"/profile?q=a%2Fb","body":bytes.map{String(format:"%02x",$0)}.joined(),"now":1000])
        }
        _ = try accounts[0].request(metadata:metadata,body:Data(repeating:255,count:8*1024*1024))
        do{_ = try accounts[0].request(metadata:metadata,body:Data(repeating:0,count:8*1024*1024+1));fatalError("oversize body accepted")}catch is CoppiceFailure{}
    }
    func seed(_ i:Int)->String {String(repeating:i==0 ? "02":"03",count:64)}
    func config(_ i:Int,_ existing:Bool,_ suffix:String="")throws->Data {
        let name="account-\(i)\(suffix)"
        let mode:[String:Any]=existing ? ["kind":"existing","account":roots[i]]:["kind":"create","seed":seed(i)]
        return try encoded(["version":1,"path":directory.appendingPathComponent(name).path,"namespace":name,"application":application,"deployment":deployment,"mode":mode])
    }
    func context(_ i:Int,_ statement:[String:Any])->[String:Any] {["application":application,"deployment":deployment,"account":roots[i],"statement":statement]}
    func call(_ account:CoppiceAccount,_ request:[String:Any])throws->[String:Any] {try decoded(account.call(encoded(request)))}
    func client(_ endpoint:CoppiceEndpoint,_ request:[String:Any])throws->[String:Any] {try decoded(endpoint.call(encoded(request)))}
    func audience()->[String:Any] {["kind":"direct","application":application,"deployment":deployment,"accounts":roots]}
    func observe(_ clients:[CoppiceEndpoint])throws {
        for c in clients {for statement in statements {_ = try client(c,["op":"observe_account","statement":statement])}}
    }
    func authorization(_ clients:[CoppiceEndpoint])throws->[String:Any] {
        var members:[[String:Any]]=[]
        for i in 0..<2 {
            let group=try client(clients[i],["op":"status"])["group"]!,offer=try client(clients[i],["op":"join_request"])["offer"]!
            let binding=try call(accounts[i],["op":"bind_group","statement":statements[i],"group":group,"offer":offer])["binding"]!
            _ = try identity(["op":"verify_binding","context":context(i,statements[i]),"group":group,"offer":offer,"binding":binding])
            members.append(["binding":binding,"offer":offer])
        }
        return ["statements":statements,"members":members]
    }
    func revokeAndRecover(_ clients:[CoppiceEndpoint],authorization:[String:Any])throws {
        let prior=statements[0]
        let next=try call(accounts[0],["op":"change_devices","seed":seed(0),"previous":prior,"devices":[]])["statement"] as! [String:Any]
        _ = try identity(["op":"verify_statement","context":context(0,next),"previous":prior])
        _ = try call(accounts[0],["op":"observe","statement":next]);statements[0]=next
        try accounts[0].close();accounts[0]=try CoppiceAccount.open(configuration:config(0,true),keys:keys)
        do{_ = try call(accounts[0],["op":"observe","statement":prior]);fatalError("account rollback accepted")}catch is CoppiceFailure{}
        do{_ = try accounts[0].request(metadata:encoded(["statement":next,"method":"GET","target":"/profile","timestamp":1000]),body:Data());fatalError("revoked device signed")}catch is CoppiceFailure{}
        try observe(clients)
        do{_ = try client(clients[0],["op":"send","sequence":2,"bytes":"00","authorization":authorization]);fatalError("revoked authorization sent")}catch is CoppiceFailure{}
        _ = try client(clients[0],["op":"send","sequence":1,"bytes":"6f776e6572"])
        var recovered=try CoppiceAccount.open(configuration:config(0,false,"-fresh"),keys:keys)
        defer{try? recovered.close()}
        let status=try call(recovered,["op":"status"])
        precondition(status["account"] as! String==roots[0] && status["device_id"] as! String != devices[0])
        _ = try call(recovered,["op":"observe","statement":next])
        let enrolled=try call(recovered,["op":"enrollment","seed":seed(0),"previous":next])["statement"] as! [String:Any]
        _ = try call(recovered,["op":"observe","statement":enrolled]);_ = try call(recovered,["op":"retire"])
        try recovered.close();recovered=try CoppiceAccount.open(configuration:config(0,true,"-fresh"),keys:keys)
        let retired=try call(recovered,["op":"status"]);precondition(retired["retired"] as? Bool==true)
        do{_ = try call(recovered,["op":"enrollment","seed":seed(0),"previous":enrolled]);fatalError("retired account signed")}catch is CoppiceFailure{}
        print("Swift generic accounts: identity vector, protected enrollment/restart, exact request proofs, checked DM bindings, revocation, immutable retry, fresh-device recovery and retirement PASS")
    }
    func close(){for account in accounts{try? account.close()}}
    deinit {close()}
}
