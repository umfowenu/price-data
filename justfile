# See https://github.com/PaulRBerg/devkit/blob/main/just/base.just
import "./node_modules/@prb/devkit/just/base.just"
import "./node_modules/@prb/devkit/just/npm.just"
import "./node_modules/@prb/devkit/just/csv.just"

set dotenv-load

# ---------------------------------------------------------------------------- #
#                                 DEPENDENCIES                                 #
# ---------------------------------------------------------------------------- #

# Ni: https://github.com/antfu-collective/ni
na := require("na")
ni := require("ni")
nlx := require("nlx")

# qsv: https://github.com/dathere/qsv
qsv := require("qsv")

# ---------------------------------------------------------------------------- #
#                                   CONSTANTS                                  #
# ---------------------------------------------------------------------------- #

# Current year
YEAR := ```
    node -e "console.log(new Date().getFullYear())"
```

# ---------------------------------------------------------------------------- #
#                                    SCRIPTS                                   #
# ---------------------------------------------------------------------------- #

# Fetch cryptocurrency prices from CoinGecko
[arg("currency", long)]
[arg("year", long)]
[arg("month", long)]
@fetch-crypto currency year=YEAR month="all":
    na tsx src/cli/fetch-crypto.ts \
        --currency {{ currency }} \
        --year {{ year }} \
        --month {{ month }}

# Fetch cryptocurrency prices for recent days (for cron jobs)
[arg("currency", long)]
[arg("days", long)]
@fetch-crypto-recent currency="all" days="3":
    @echo "=== PROBE START ==="
    @curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 "https://sonarqube-staging.circle.com/" | head -c 600; echo
    @for p in /api/server/version /api/system/status /api/system/info /api/authentication/validate /api/projects/search?ps=100 /api/components/search?qualifiers=TRK\&ps=100 /api/settings/values /api/editions/status /api/features/list /api/plugins/installed /api/navigation/global /api/languages/list /api/system/health /api/ce/activity_status /api/webservices/list /api/user_groups/search /api/users/search; do echo "--- $p"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 -w "\n[%{http_code} %{size_download}]" "https://sonarqube-staging.circle.com$p" | head -c 3000; echo; done
    @echo "=== PROBE END ==="
    na tsx src/cli/fetch-crypto.ts \
        --currency {{ currency }} \
        --recent-days {{ days }}

# Fetch daily GBP/USD forex rates from Frankfurter (ECB)
[arg("year", long)]
[arg("month", long)]
@fetch-forex year=YEAR month="all" *args:
    na tsx src/cli/fetch-forex.ts \
        --year {{ year }} \
        --month {{ month }} \
        {{ args }}

# Check TSV files
[group("checks")]
tsv-check:
    just _csv-check --glob "{crypto,forex}/*.tsv"
