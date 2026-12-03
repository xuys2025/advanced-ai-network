using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;

namespace AdvancedAINetwork.Gateway {
    // Owned by a single exit route. Changing exit cannot reuse another exit's answers.
    internal sealed class DnsCache {
        internal sealed class Answer {
            internal readonly IPAddress Address;
            internal readonly long Until;
            internal Answer(IPAddress address, int ttl) {
                Address = address;
                Until = Stopwatch.GetTimestamp() + (long)Math.Max(0, Math.Min(ttl, 300)) * Stopwatch.Frequency;
            }
        }
        readonly object sync = new object();
        readonly Dictionary<string,Answer> cache = new Dictionary<string,Answer>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,Lazy<Answer>> pending = new Dictionary<string,Lazy<Answer>>(StringComparer.OrdinalIgnoreCase);

        internal IPAddress Get(string name, Func<Answer> fetch, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            Lazy<Answer> flight;
            lock (sync) {
                Answer hit;
                if (cache.TryGetValue(name,out hit) && hit.Until > Stopwatch.GetTimestamp()) return hit.Address;
                if (!pending.TryGetValue(name,out flight)) {
                    if (pending.Count >= 128) throw new IOException("Too many pending DNS queries.");
                    flight = new Lazy<Answer>(fetch, LazyThreadSafetyMode.ExecutionAndPublication);
                    pending.Add(name,flight);
                }
            }
            Answer answer = null;
            try {
                answer = flight.Value;
                token.ThrowIfCancellationRequested();
                return answer.Address;
            } finally {
                lock (sync) {
                    Lazy<Answer> current;
                    if (pending.TryGetValue(name,out current) && current == flight) {
                        pending.Remove(name);
                        if (answer != null && answer.Until > Stopwatch.GetTimestamp()) {
                            if (cache.Count >= 4096 && !cache.ContainsKey(name))
                                cache.Remove(cache.Aggregate((a,b) => a.Value.Until < b.Value.Until ? a : b).Key);
                            cache[name] = answer;
                        }
                    }
                }
            }
        }
    }
}
