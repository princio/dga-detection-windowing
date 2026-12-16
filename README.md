# dga-detection-windowing

`C` · `SQL` · `PostgreSQL` · `libpq` · `pthreads` · `OpenSSL` · `Valgrind`

**Looks for computers infected by malware, from the internet names they request.**

I designed and wrote it during my PhD, first in C and then in SQL, to analyse about
**393 million DNS messages** from a university network, the
[TI-2016 DNS dataset](https://doi.org/10.21227/9ync-vv09).

## From C to SQL

```
2023  C engine     messages leave the database  →  C groups and counts them
2024  PostgreSQL   messages stay in the database  →  SQL groups and counts them
```

1. **An engine in C (July 2023 – May 2024),** about 7,900 lines. It reads the
   messages from the database, groups them into windows (blocks of consecutive
   messages) and scores them. To find the best settings it tries up to 7,680
   combinations, reading the data only once, and measures them with
   cross-validation.
2. **The bottleneck.** The slowest part was building the windows. In April 2024 the
   engine began to leave some of the grouping to the database.
3. **A redesign in PostgreSQL (June – November 2024).** Building the windows moved
   entirely next to the data. It became more efficient, and simpler to change: a
   new measure is a different query, not a change to the engine.

## Why the SQL version is efficient

The work is in how the data is organised, to avoid repeating the same
work for every window:

| Choice | Effect |
|---|---|
| **One partition per day** | a window reads only its own day |
| **An index on the window number**, `floor(seconds / 3600)` | PostgreSQL goes straight to the messages of that hour |
| **Materialized views** | what every window needs is prepared once: model scores, malware families, whether a name was already seen |
| **Indexes that include the columns used most** | PostgreSQL can often answer without reading the table |

See [`messages.sql`](sql/messages.sql) and [`functions.sql`](sql/functions.sql).

## The problem

Some malware contacts its operator through thousands of generated names, such as
`kqxvbzjwpt.com`. A machine learning model can tell how suspicious one name is,
but normal traffic contains strange names too, so one name is not enough.

This project groups the traffic into **windows**, for example everything a
computer asked for in one hour, and judges all the names together: how many look
generated, how many do not exist, how often they repeat.

```
DNS messages  →  windows  →  numbers for each window  →  infected or not?
```

---

# For developers

## The two versions

| | [`c/`](c) | [`sql/`](sql) |
|---|---|---|
| A window is | a fixed number of requests, such as 50 | a span of time, such as one hour |
| Computed for | a capture | a network, or each host in it |
| Result | the sum of the LSTM logits, for each combination of parameters | metrics: queries, names that do not exist, names that look generated, repetitions per name |
| Data | the public CTU captures (CTU-13 and CTU-SME) | [TI-2016 DNS dataset](https://doi.org/10.21227/9ync-vv09): ten days of a university network |

The parameter sweep and the cross-validation exist only in C. The first SQL query,
[`example_windowing_select.sql`](sql/example_windowing_select.sql), still uses
windows of 50 requests, like the engine.

## SQL

| File | Content |
|---|---|
| [`messages.sql`](sql/messages.sql) | the table of the messages, its partitions and indexes |
| [`functions.sql`](sql/functions.sql) | the materialized views (`m3_rn`, `bigdn_m3_*`) and the functions: `get_window_all2` returns the messages of a window, `get_metrics` and `get_hourdn_statistics` its metrics |
| [`final/`](sql/final) | the last queries: [`perfect.sql`](sql/final/perfect.sql) computes the metrics per hour and malware family, [`get_metrics_mw.sql`](sql/final/get_metrics_mw.sql) those of each host |
| other files | earlier queries, kept as they were |

```sql
SELECT * FROM get_window_all2(0, 3600, 3); -- first day, fourth hour
```

## C

```sh
sudo apt install libpq-dev libssl-dev libncurses-dev
make -C c prod        # -> c/bin/binary_prod
```

[`c/README.md`](c/README.md) describes the windows, the score and the parameters.

## Known limitations

- **Recognising infected hosts remains an open problem.** This code prepares and
  measures the windows; the labelled examples were too few for a reliable
  detector.
- **It does not run without the database**, which is not included: the traffic is the
  [TI-2016 DNS dataset](https://doi.org/10.21227/9ync-vv09) (Singh et al., IEEE Dataport, 2019), and the malware families come from
  [DGArchive](https://dgarchive.caad.fkie.fraunhofer.de/), which is licensed.
- The C engine has the database connection and some output paths written in the
  code, and is set to a reduced run: 8 combinations and 5 captures.
- The index on the window number only serves windows of one hour.
- Some SQL files are drafts and do not run as they are, such as
  `final/windowing.sql`.

## License

MIT, see [`LICENSE`](LICENSE). `c/` also contains work by others, both MIT:
[c-project-template](https://github.com/pantuza/c-project-template) by Gustavo
Pantuza ([`c/LICENSE`](c/LICENSE)), for the Makefile and the command line, and
[c-logger](https://github.com/yksz/c-logger) by Yuki Suzumoto
([`c/LICENSE.c-logger`](c/LICENSE.c-logger)), in `logger.c` and `logger.h`.

## Use of AI

In December 2026 I used Claude, an AI assistant by Anthropic, to prepare this
project for publication. It extracted the code and its history
from the larger repository of my PhD, leaving out the data files, exported
`messages.sql` and `functions.sql` from my database, wrote the READMEs and fixed
the build of the C engine on recent compilers. It did not change the logic of the
engine or of the queries.
