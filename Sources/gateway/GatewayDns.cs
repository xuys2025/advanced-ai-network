using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace AdvancedAINetwork.Gateway {
    // Resolve over the same gateway, without consulting protected synthetic DNS
    // addresses or the machine's unrelated system proxy.
    public sealed class GatewayDns {
        readonly GatewayTransport transport;
        readonly GatewayTransport.Route route;
        readonly CancellationToken stopping;
        public GatewayDns(GatewayTransport transport, GatewayTransport.Route route=null)
            : this(transport, route, CancellationToken.None) {}
        internal GatewayDns(GatewayTransport transport, GatewayTransport.Route route, CancellationToken stopping) {
            this.transport = transport;
            this.route = route;
            this.stopping = stopping;
        }
        public IPAddress Resolve(string name) {
            stopping.ThrowIfCancellationRequested();
            using (var active = route == null ? transport.RetainActiveRoute() : null)
                return ResolveOn(name,route ?? active,route != null);
        }
        internal IPAddress ResolveOn(string name, GatewayTransport.Route selected, bool probe) {
            stopping.ThrowIfCancellationRequested();
            IPAddress numeric;
            if (IPAddress.TryParse(name, out numeric)) {
                if (numeric.AddressFamily != AddressFamily.InterNetwork) throw new IOException("IPv6 is not enabled.");
                return numeric;
            }
            name = new IdnMapping().GetAscii(name.TrimEnd('.')).ToLowerInvariant();
            long generation = transport.RequireDnsRoute(selected, probe);
            var address = selected.DnsFor(generation).Get(name, () => {
                byte[] query = Query(name);
                using (var socket = transport.OpenResolver(selected, probe))
                using (stopping.Register(socket.Dispose)) {
                    stopping.ThrowIfCancellationRequested();
                    if (transport.RequireDnsRoute(selected, probe) != generation) throw new IOException("Dedicated DNS route changed.");
                    int ttl, maxAge, age;
                    byte[] reply = DohClient.Exchange(socket.Client, query, out maxAge, out age);
                    var ip = Parse(query, reply, out ttl);
                    return new DnsCache.Answer(ip, Math.Max(0, Math.Min(ttl, maxAge) - age));
                }
            }, stopping);
            stopping.ThrowIfCancellationRequested();
            if (transport.RequireDnsRoute(selected, probe) != generation) throw new IOException("Dedicated DNS route changed.");
            return address;
        }
        internal static byte[] Query(string name) {
            if (name.Length == 0 || name.Length > 253) throw new IOException("Invalid DNS name.");
            byte[] id = new byte[2]; using (var random = RandomNumberGenerator.Create()) random.GetBytes(id);
            var query = new List<byte> { id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (string label in name.Split('.')) {
                if (label.Length == 0 || label.Length > 63) throw new IOException("Invalid DNS label.");
                foreach (char c in label) if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_')) throw new IOException("Invalid DNS label.");
                query.Add((byte)label.Length); query.AddRange(Encoding.ASCII.GetBytes(label));
            }
            query.AddRange(new byte[] { 0, 0, 1, 0, 1 }); return query.ToArray();
        }
        static int U16(byte[] bytes, int offset) { if (offset + 2 > bytes.Length) throw new IOException("Truncated DNS response."); return bytes[offset] * 256 + bytes[offset + 1]; }
        static string ReadName(byte[] data, ref int offset) {
            var name = new StringBuilder();
            int cursor = offset, next = -1, limit = cursor;
            for (int hops = 0; hops < 256 && cursor < data.Length; hops++) {
                int size = data[cursor++];
                if (size == 0) {
                    offset = next < 0 ? cursor : next;
                    return name.ToString();
                }
                if ((size & 192) == 192) {
                    if (cursor >= data.Length) break;
                    int target = ((size & 63) << 8) | data[cursor++];
                    if (target < 12 || target >= limit) break;
                    if (next < 0) next = cursor;
                    limit = cursor = target;
                    continue;
                }
                if (size > 63 || cursor + size > data.Length) break;
                if (name.Length > 0) name.Append('.');
                if (name.Length + size > 253) break;
                for (int i = 0; i < size; i++) {
                    byte c = data[cursor++];
                    if (c < 33 || c > 126 || c == '.') throw new IOException("Invalid DNS label.");
                    name.Append((char)c);
                }
            }
            throw new IOException("Invalid DNS name or compression pointer.");
        }
        sealed class Record {
            internal IPAddress Address;
            internal string Alias;
            internal int Ttl = 300;
        }
        internal static IPAddress Parse(byte[] query, byte[] answer, out int ttl) {
            ttl = 0;
            if (query.Length < 17 || answer.Length < 12 || answer[0] != query[0] || answer[1] != query[1] ||
                (answer[2] & 0xfa) != 0x80 || (answer[3] & 15) != 0 || U16(answer, 4) != 1)
                throw new IOException("DNS resolution did not return a valid response.");
            int offset = 12, question = 12;
            string wanted = ReadName(query, ref question);
            if (!String.Equals(wanted, ReadName(answer, ref offset), StringComparison.OrdinalIgnoreCase) ||
                U16(answer, offset) != 1 || U16(answer, offset + 2) != 1)
                throw new IOException("Unexpected DNS question.");
            offset += 4;
            var records = new Dictionary<string,Record>(StringComparer.OrdinalIgnoreCase);
            int count = U16(answer, 6);
            for (int i = 0; i < count; i++) {
                string owner = ReadName(answer, ref offset);
                if (offset + 10 > answer.Length) throw new IOException("Truncated DNS record.");
                int type = U16(answer, offset), cls = U16(answer, offset+2), size = U16(answer, offset+8);
                uint lifetime = ((uint)answer[offset+4]<<24) | ((uint)answer[offset+5]<<16) |
                    ((uint)answer[offset+6]<<8) | answer[offset+7];
                offset += 10;
                int end = offset + size;
                if (end > answer.Length) throw new IOException("Truncated DNS data.");
                if (cls == 1 && (type == 1 || type == 5)) {
                    Record r;
                    if (!records.TryGetValue(owner,out r)) records.Add(owner,r = new Record());
                    r.Ttl = Math.Min(r.Ttl,(int)Math.Min(lifetime,300u));
                    if (type == 1) {
                        if (size != 4 || r.Alias != null) throw new IOException("Invalid DNS address record.");
                        if (r.Address == null) r.Address = new IPAddress(new byte[]{answer[offset],answer[offset+1],answer[offset+2],answer[offset+3]});
                    } else {
                        string alias = ReadName(answer,ref offset);
                        if (offset != end || alias.Length == 0 || r.Address != null ||
                            (r.Alias != null && !String.Equals(r.Alias,alias,StringComparison.OrdinalIgnoreCase)))
                            throw new IOException("Invalid DNS alias.");
                        r.Alias = alias;
                    }
                }
                offset = end;
            }
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ttl = 300;
            Record row;
            while (visited.Count < 32 && visited.Add(wanted) && records.TryGetValue(wanted,out row)) {
                ttl = Math.Min(ttl,row.Ttl);
                if (row.Address != null) return row.Address;
                wanted = row.Alias;
            }
            throw new IOException("DNS response has no IPv4 address for the question.");
        }
        internal static byte[] Read(Stream stream, int count) {
            if (count < 1 || count > 65535) throw new IOException("Invalid response length.");
            var bytes = new byte[count];
            for (int position = 0; position < count;) {
                int read = stream.Read(bytes, position, count - position);
                if (read == 0) throw new EndOfStreamException();
                position += read;
            }
            return bytes;
        }
    }
}
