# Load tests

## Noisy neighbour

Can one project's trouble reach another? The test starts a real hosted server with two
projects. "Quiet" gets 2 logins a second. "Noisy" is flooded by 40 clients that log in
again as soon as they get an answer, and then its database freezes as well.

```
docker compose up -d --wait
uv run python loadtest/noisy_neighbour.py
```

Measured on a 4-core, 8 GB laptop that also ran the clients and databases. Compare the
rows with each other; they do not show production capacity. Each phase has only 30
quiet logins, so small differences mean nothing.

### What the quiet project experienced

| Situation | | Logins that worked | Median | p95 |
|---|---|---|---|---|
| Noisy project flooded | before | 13% | 0.19 s | 8.98 s |
| | after, run 1 | 100% | 1.19 s | 1.52 s |
| | after, run 2 | 100% | 1.15 s | 1.45 s |
| Noisy project's database frozen | before | 100% | 0.19 s | 0.51 s |
| | after, run 1 | 100% | 0.15 s | 0.24 s |
| | after, run 2 | 100% | 0.13 s | 0.20 s |
| No noise | before | 100% | 0.40 s | 0.89 s |
| | after, run 1 | 100% | 0.12 s | 0.20 s |
| | after, run 2 | 100% | 0.11 s | 0.15 s |

The low median "before" is misleading: most of those requests were refused at once.
The "no noise" rows differ because the laptop was busier during the first run. Nothing
we changed should affect them, so they show how much results vary by themselves.

### What the noisy project experienced with its database frozen

| | Median time to fail | Longest |
|---|---|---|
| before | 10.85 s | 15.87 s |
| after, run 1 | 2.04 s | 7.96 s |
| after, run 2 | 2.04 s | 6.32 s |

### What changed between the runs

- Projects take turns for password workers, each with its own queue. Before, they shared
  one queue, which the flood filled.
- A request waits at most 2 seconds for a database connection. Before, it waited until
  one was free.

### What is still not solved

During a flood, the quiet project's logins take about 1.2 seconds instead of 0.1. They
get their turn, but the CPU is still shared. More cores or cheaper hashing would help.
