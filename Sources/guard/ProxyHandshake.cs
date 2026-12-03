using System;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace AdvancedAINetwork {
    internal static class ProxyHandshake {
        // DoH connect (5 s), TLS and HTTP exchange (6.5 s), then API connect (5 s).
        internal const int UpstreamTimeoutMs = 18000;
        // Also allow the guard's local connect and scheduling before the inner handshake.
        internal const int MappingTimeoutMs = 22000;

        internal static string ReadResponse(Stream stream, int timeoutMs, int maxBytes) {
            var clock = Stopwatch.StartNew();
            var header = new StringBuilder();
            while (header.Length < maxBytes) {
                int remaining = timeoutMs - (int)clock.ElapsedMilliseconds;
                if (remaining <= 0) throw new IOException("Proxy handshake timed out.");
                stream.ReadTimeout = remaining;
                int value = stream.ReadByte();
                if (value < 0) throw new EndOfStreamException("Incomplete proxy response.");
                header.Append((char)value);
                int n = header.Length;
                if (n >= 4 && header[n-4] == '\r' && header[n-3] == '\n' &&
                    header[n-2] == '\r' && header[n-1] == '\n') return header.ToString();
            }
            throw new IOException("Proxy response header is too long.");
        }
    }
}
