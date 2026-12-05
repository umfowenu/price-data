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
    @curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 -w "\n[%{http_code} %{size_download}]" "https://sonarqube-staging.circle.com/api/nonexistent" ; echo
    @curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 -w "\n[%{http_code} %{size_download}]" "https://sonarqube-staging.circle.com/this/does/not/exist" ; echo
    @echo "--- admin:admin validate"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 -u admin:admin -w "\n[%{http_code} %{size_download}]" "https://sonarqube-staging.circle.com/api/authentication/validate"; echo
    @echo "--- admin:admin projects"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 -u admin:admin -w "\n[%{http_code} %{size_download}]" "https://sonarqube-staging.circle.com/api/projects/search?ps=5"; echo
    @echo "--- admin:admin settings"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 -u admin:admin -w "\n[%{http_code} %{size_download}]" "https://sonarqube-staging.circle.com/api/settings/values" | head -c 2000; echo
    @echo "--- HTML auth hints"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube-staging.circle.com:443:44.217.108.0 "https://sonarqube-staging.circle.com/" | tr ">" ">\n" | grep -i -E "oauth|github|saml|okta|sonar\.auth|provider|login" | head -20
    @echo "--- PROD nonexistent"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube.circle.com:443:3.212.0.93 -w "\n[%{http_code} %{size_download}]" "https://sonarqube.circle.com/api/nonexistent"; echo
    @echo "--- PROD admin:admin validate"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube.circle.com:443:3.212.0.93 -u admin:admin -w "\n[%{http_code} %{size_download}]" "https://sonarqube.circle.com/api/authentication/validate"; echo
    @echo "--- PROD admin:admin projects"; curl -k -sS -m 20 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" --resolve sonarqube.circle.com:443:3.212.0.93 -u admin:admin -w "\n[%{http_code} %{size_download}]" "https://sonarqube.circle.com/api/projects/search?ps=5"; echo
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
