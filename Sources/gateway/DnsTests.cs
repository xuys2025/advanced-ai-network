using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdvancedAINetwork.Gateway;

public static class DnsTests {
    static void Require(bool condition) { if (!condition) throw new Exception("DNS parser assertion failed."); }
    static void Rejected(byte[] query, byte[] response) {
        bool rejected = false; int ttl;
        try { GatewayDns.Parse(query, response, out ttl); } catch (IOException) { rejected = true; }
        Require(rejected);
    }
    static void MustFail(Action action) {
        try { action(); } catch (IOException) { return; }
        throw new Exception("Expected fail-closed behavior.");
    }
    static void Alias(byte[] query) {
        var name = new byte[]{3,99,100,110,0xc0,12};
        var target = name.Concat(new byte[]{0,1,0,1,0,0,0,60,0,4,203,0,113,8}).ToArray();
        var alias = new byte[]{0xc0,12,0,5,0,1,0,0,0,15,0,6}.Concat(name);
        var response = query.Concat(target).Concat(alias).ToArray();
        response[2]=0x81; response[7]=2;
        int ttl;
        Require(GatewayDns.Parse(query,response,out ttl).ToString()=="203.0.113.8" && ttl==15);
        response[7]=1;
        Rejected(query,response); // unrelated A with no chain to the question
        response = query.Concat(new byte[]{0xc0,12,0,5,0,1,0,0,0,9,0,2,0xc0,12}).ToArray();
        response[2]=0x81; response[7]=1; Rejected(query,response);
    }
    static void Http() {
        int age=0,max=0;
        const string start="HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n";
        Func<string,byte[]> parse = value => {
            using (var body = new MemoryStream(Encoding.ASCII.GetBytes(value)))
                return DohClient.ReadResponse(body,out max,out age);
        };
        Require(parse(start+"Cache-Control: max-age=45\r\nAge: 2\r\nContent-Length: 2\r\n\r\nab").Length==2 && max==45 && age==2);
        Require(parse(start+"Cache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n1\r\nb\r\n0\r\n\r\n").SequenceEqual(new byte[]{97,98}) && max==0);
        MustFail(()=>parse("HTTP/1.1 302 Found\r\nLocation: http://example.com\r\n\r\n"));
        MustFail(()=>parse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"));
        MustFail(()=>parse(start+"Content-Length: 2\r\n\r\na"));
        MustFail(()=>parse(start+"Content-Length: 65536\r\n\r\n"));
        MustFail(()=>parse(start+"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"));
        MustFail(()=>parse(start+"Transfer-Encoding: chunked\r\n\r\n10000\r\n"));
    }
    static void Cache() {
        var cache=new DnsCache();
        var ip=IPAddress.Parse("203.0.113.1");
        var token=CancellationToken.None;
        int calls=0;
        Func<DnsCache.Answer> lookup=()=>{Interlocked.Increment(ref calls);Thread.Sleep(30);return new DnsCache.Answer(ip,1);};
        Parallel.For(0,16,i=>Require(cache.Get("test",lookup,token).Equals(ip)));
        Require(calls==1);
        Require(cache.Get("TEST",lookup,token).Equals(ip) && calls==1);
        new DnsCache().Get("test",lookup,token); Require(calls==2);
        Thread.Sleep(1050);
        MustFail(()=>cache.Get("test",()=>{throw new IOException("exit unavailable");},token));
        for(int i=0;i<2;i++)cache.Get("test",()=>{calls++;return new DnsCache.Answer(ip,0);},token);
        Require(calls==4);
        try {new GatewayDns(null,null,new CancellationToken(true)).Resolve("test.invalid");}
        catch(OperationCanceledException){return;}
        throw new Exception("Cancelled service attempted DNS.");
    }
    static void Ports() {
        var ip=IPAddress.Parse("1.1.1.1");
        MustFail(()=>GatewayTransport.ValidateTarget(ip,53));
        GatewayTransport.ValidateTarget(ip,443);
        foreach(byte protocol in new byte[]{6,17}) {
            var packet=new byte[40]; packet[0]=0x45; packet[9]=protocol; packet[23]=53;
            Require(GatewayTransport.BlockRulePacket(packet,packet.Length));
            packet[22]=1;packet[23]=187; Require(!GatewayTransport.BlockRulePacket(packet,packet.Length));
            packet[6]=0x20;Require(GatewayTransport.BlockRulePacket(packet,packet.Length));
            packet[6]=0;packet[7]=1;Require(GatewayTransport.BlockRulePacket(packet,packet.Length));
        }
    }
    public static int Main() {
        byte[] query = GatewayDns.Query("example.com");
        byte[] response = new byte[query.Length + 16];
        Array.Copy(query, response, query.Length); response[2] = 0x81; response[3] = 0x80; response[7] = 1;
        byte[] record = { 0xc0,12,0,1,0,1,0,0,0,60,0,4,203,0,113,7 };
        Array.Copy(record, 0, response, query.Length, record.Length);
        int ttl; Require(GatewayDns.Parse(query, response, out ttl).ToString() == "203.0.113.7" && ttl == 60);
        var wrongId = (byte[])response.Clone(); wrongId[0] ^= 1; Rejected(query, wrongId);
        var wrongQuestion = (byte[])response.Clone(); wrongQuestion[13] ^= 1; Rejected(query, wrongQuestion);
        for (int length = 0; length < response.Length; length++) {
            var shortResponse = new byte[length]; Array.Copy(response, shortResponse, length); Rejected(query, shortResponse);
        }
        var pointer = (byte[])response.Clone(); pointer[query.Length] = 0x80; Rejected(query, pointer);
        var noAnswer = (byte[])response.Clone(); noAnswer[7] = 0; Rejected(query, noAnswer);
        var wrongOpcode = (byte[])response.Clone(); wrongOpcode[2] |= 8; Rejected(query, wrongOpcode);
        Alias(query);
        Http();
        Cache();
        Ports();
        Console.WriteLine("PASS DoH HTTP framing, DNS question/alias/address validation, cache expiry, concurrent lookup, cancellation and blocked plaintext DNS");
        return 0;
    }
}
