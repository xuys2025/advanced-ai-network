using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;

namespace AdvancedAINetwork.Gateway {
    // Operates only on the socket supplied by the route. There is no hostname dial,
    // HTTP proxy discovery, redirect handler, or secondary resolver.
    internal static class DohClient {
        internal static readonly IPAddress Address = IPAddress.Parse("1.1.1.1");
        const string Host = "cloudflare-dns.com";
        const int MaxDns = 65535;

        internal static byte[] Exchange(TcpClient socket, byte[] query, out int maxAge, out int age) {
            // Bound TLS authentication as well as the entire reply, including slow streams.
            using (var deadline = new Timer(_ => socket.Close(),null,6500,Timeout.Infinite))
            using (var tls = new SslStream(socket.GetStream(),false)) {
                tls.AuthenticateAsClient(Host,null,SslProtocols.Tls12 | (SslProtocols)12288,true);
                if (!tls.IsAuthenticated || !tls.IsEncrypted) throw new AuthenticationException("DoH authentication failed.");
                byte[] header = Encoding.ASCII.GetBytes("POST /dns-query HTTP/1.1\r\nHost: "+Host+
                    "\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: "+
                    query.Length.ToString(CultureInfo.InvariantCulture)+"\r\n\r\n");
                tls.Write(header,0,header.Length);
                tls.Write(query,0,query.Length);
                using (var input = new BufferedStream(tls,4096)) return ReadResponse(input,out maxAge,out age);
            }
        }

        static string Line(Stream input, ref int budget) {
            var line = new StringBuilder();
            while (budget-- > 1) {
                int c = input.ReadByte();
                if (c == '\r') {
                    budget--;
                    if (input.ReadByte() == '\n') return line.ToString();
                    break;
                }
                if (c < 32 && c != '\t' || c > 126) break;
                line.Append((char)c);
            }
            throw new IOException("Invalid or oversized DoH HTTP header.");
        }
        static int Nonnegative(string value) {
            int n;
            if (!int.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n))
                throw new IOException("Invalid DoH HTTP number.");
            return n;
        }
        internal static byte[] ReadResponse(Stream input, out int maxAge, out int age) {
            maxAge = 300; age = 0;
            int budget = 16384;
            string[] status = Line(input,ref budget).Split(' ');
            if (status.Length < 2 || (status[0] != "HTTP/1.1" && status[0] != "HTTP/1.0") || status[1] != "200")
                throw new IOException("DoH did not return HTTP 200.");
            var fields = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            for (string line; (line=Line(input,ref budget)).Length != 0;) {
                int split = line.IndexOf(':');
                if (split <= 0) throw new IOException("Malformed DoH HTTP header.");
                string name = line.Substring(0,split), value = line.Substring(split+1).Trim();
                if (name != name.Trim()) throw new IOException("Malformed DoH HTTP field name.");
                if (name.Equals("Cache-Control",StringComparison.OrdinalIgnoreCase) && fields.ContainsKey(name))
                    fields[name] += ","+value;
                else if (!fields.ContainsKey(name)) fields.Add(name,value);
                else if (name.Equals("Content-Length",StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("Transfer-Encoding",StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("Content-Type",StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("Age",StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("Content-Encoding",StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Ambiguous DoH HTTP headers.");
            }
            string field;
            if (!fields.TryGetValue("Content-Type",out field) || !string.Equals(field.Split(';')[0].Trim(),"application/dns-message",StringComparison.OrdinalIgnoreCase))
                throw new IOException("Unexpected DoH media type.");
            if (fields.TryGetValue("Content-Encoding",out field) && !string.Equals(field,"identity",StringComparison.OrdinalIgnoreCase))
                throw new IOException("Unexpected DoH encoding.");
            if (fields.TryGetValue("Age",out field)) age = Nonnegative(field);
            if (fields.TryGetValue("Cache-Control",out field)) {
                foreach (string item in field.ToLowerInvariant().Split(',')) {
                    string directive = item.Trim();
                    if (directive == "no-store" || directive.Split('=')[0] == "no-cache") maxAge = 0;
                    if (directive.StartsWith("max-age=",StringComparison.Ordinal))
                        maxAge = Math.Min(maxAge,Nonnegative(directive.Substring(8).Trim('"')));
                }
            }
            if (fields.TryGetValue("Transfer-Encoding",out field)) {
                if (fields.ContainsKey("Content-Length") || !string.Equals(field,"chunked",StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Unexpected DoH transfer encoding.");
                using (var body = new MemoryStream()) {
                    while (true) {
                        string line=Line(input,ref budget);
                        int count;
                        if (!int.TryParse(line.Split(';')[0],NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture,out count) ||
                            count<0 || count>MaxDns-body.Length) throw new IOException("Invalid DoH chunk size.");
                        if (count==0) {
                            if (Line(input,ref budget).Length!=0) throw new IOException("Unexpected DoH trailers.");
                            return body.ToArray();
                        }
                        byte[] chunk=GatewayDns.Read(input,count); body.Write(chunk,0,count);
                        if (Line(input,ref budget).Length!=0) throw new IOException("Malformed DoH chunk.");
                    }
                }
            }
            if (fields.TryGetValue("Content-Length",out field)) return GatewayDns.Read(input,Nonnegative(field));
            using (var body = new MemoryStream()) {
                var buffer=new byte[4096];
                for(int n;(n=input.Read(buffer,0,buffer.Length))!=0;) {
                    if(body.Length+n>MaxDns)throw new IOException("Oversized DoH response.");
                    body.Write(buffer,0,n);
                }
                return body.ToArray();
            }
        }
    }
}
