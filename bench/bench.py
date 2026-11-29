"""Reference benchmarks for the Python implementation. Run from the repo root: python bench/bench.py"""
import sys, time, random, tracemalloc
sys.path.insert(0, ".")
from shield import Shield, ShieldConfig, client_key
from core import Pipeline, Stage

# 1) client_key cost
t=time.perf_counter()
for i in range(100000): client_key("198.51.100.%d" % (i % 250))
ck=(time.perf_counter()-t)/100000*1e6
print(f"client_key: {ck:.2f} us/call")

# 2) decide() normal traffic: 1000 repeat clients
s=Shield(ShieldConfig(rate=1e9,burst=1e9))
ips=["10.0.%d.%d"%(i//250,i%250) for i in range(1000)]
t=time.perf_counter(); N=200000
for i in range(N): s.decide(ips[i%1000], is_browser=False)
d=time.perf_counter()-t
print(f"decide, repeat clients: {N/d:,.0f} req/s ({d/N*1e6:.1f} us)")

# 3) spoofed flood: every request a new random IPv4
tracemalloc.start()
s=Shield(ShieldConfig())
t=time.perf_counter(); N=200000
for i in range(N): s.decide("%d.%d.%d.%d"%tuple(random.randrange(1,255) for _ in range(4)), is_browser=True)
d=time.perf_counter()-t
cur,peak=tracemalloc.get_traced_memory()
print(f"spoofed flood: {N/d:,.0f} req/s; trust records {len(s.trust):,}; memory {cur/1e6:.0f} MB after {N:,} req -> ~{cur/N:.0f} B/source")
tracemalloc.stop()

# 4) limiter eviction when full
from shield import RateLimiter
rl=RateLimiter(1,5,max_keys=20000)
t=time.perf_counter()
for i in range(40000): rl.allow("%d.%d.%d.%d"%(10,(i>>16)&255,(i>>8)&255,i&255))
print(f"limiter with eviction (cap 20k, 40k new keys): {40000/(time.perf_counter()-t):,.0f} new keys/s")

# 5) optimizer scaling
for n in (10,12,14):
    st=[Stage(f"s{i}",requires={"in"},provides={f"o{i}"},cost=random.uniform(1,100),exit_rate=random.uniform(0,.5)) for i in range(n)]
    p=Pipeline(st,inputs=["in"]); t=time.perf_counter(); p.optimize(); print(f"optimize n={n}: {time.perf_counter()-t:.2f}s")
