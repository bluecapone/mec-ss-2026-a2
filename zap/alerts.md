# ZAP full scan alerts (zap-full.json)

Scan finished: 2026-12-18T22:16:03Z (ZAP report generated: Fri, 18 Dec 2026 22:15:57)

Scan: authenticated (remember + session cookies injected), target http://web:5000 inside the compose network, final app code (NUL guards, random secret key). One row per alert instance (URL shown without query string).

## Summary (instances per alert type)

| Alert | pluginId | Risk | Instances |
|---|---|---|---|
| Cross Site Scripting (Persistent) | 40014 | High | 3 |
| Cross Site Scripting (Reflected) | 40012 | High | 4 |
| SQL Injection | 40018 | High | 18 |
| SQL Injection - PostgreSQL | 40018 | High | 4 |
| SQL Injection - PostgreSQL (Time Based) | 40022 | High | 2 |
| Absence of Anti-CSRF Tokens | 10202 | Medium | 5 |
| Buffer Overflow | 30001 | Medium | 5 |
| CSP: Failure to Define Directive with No Fallback | 10055 | Medium | 2 |
| Content Security Policy (CSP) Header Not Set | 10038 | Medium | 5 |
| Missing Anti-clickjacking Header | 10020 | Medium | 5 |
| Cookie without SameSite Attribute | 10054 | Low | 2 |
| Server Leaks Version Information via "Server" HTTP Response Header Field | 10036 | Low | 5 |
| Timestamp Disclosure - Unix | 10096 | Low | 2 |
| X-Content-Type-Options Header Missing | 10021 | Low | 5 |
| Authentication Request Identified | 10111 | Informational | 5 |
| GET for POST | 10058 | Informational | 4 |
| Information Disclosure - Sensitive Information in URL | 10024 | Informational | 2 |
| Information Disclosure - Suspicious Comments | 10027 | Informational | 2 |
| Modern Web Application | 10109 | Informational | 2 |
| Session Management Response Identified | 10112 | Informational | 2 |
| User Agent Fuzzer | 10104 | Informational | 3 |

Total instances: 87

## All instances

| Alert | pluginId | Risk (confidence) | URL | Method | Param | Attack |
|---|---|---|---|---|---|---|
| Missing Anti-clickjacking Header | 10020 | Medium (Medium) | / | GET | x-frame-options |  |
| Timestamp Disclosure - Unix | 10096 | Low (Low) | / | GET |  |  |
| Timestamp Disclosure - Unix | 10096 | Low (Low) | / | GET |  |  |
| X-Content-Type-Options Header Missing | 10021 | Low (Medium) | / | GET | x-content-type-options |  |
| Absence of Anti-CSRF Tokens | 10202 | Medium (Low) | /part1.html | GET |  |  |
| Missing Anti-clickjacking Header | 10020 | Medium (Medium) | /part1.html | GET | x-frame-options |  |
| Absence of Anti-CSRF Tokens | 10202 | Medium (Low) | /part1_2fa | GET |  |  |
| Absence of Anti-CSRF Tokens | 10202 | Medium (Low) | /part1_2fa | GET |  |  |
| Content Security Policy (CSP) Header Not Set | 10038 | Medium (High) | /part1_2fa | GET |  |  |
| Missing Anti-clickjacking Header | 10020 | Medium (Medium) | /part1_2fa | GET | x-frame-options |  |
| Server Leaks Version Information via "Server" HTTP Response Header Field | 10036 | Low (High) | /part1_2fa | GET |  |  |
| User Agent Fuzzer | 10104 | Informational (Medium) | /part1_2fa | POST | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |
| X-Content-Type-Options Header Missing | 10021 | Low (Medium) | /part1_2fa | GET | x-content-type-options |  |
| Authentication Request Identified | 10111 | Informational (Low) | /part1_correct | POST | c_username |  |
| Authentication Request Identified | 10111 | Informational (Low) | /part1_correct | POST | c_username |  |
| Content Security Policy (CSP) Header Not Set | 10038 | Medium (High) | /part1_correct | GET |  |  |
| Cookie without SameSite Attribute | 10054 | Low (Medium) | /part1_correct | POST | session |  |
| Cookie without SameSite Attribute | 10054 | Low (Medium) | /part1_correct | POST | session |  |
| SQL Injection | 40018 | High (Low) | /part1_correct | POST | c_username | ZAP' AND '1'='1 |
| Server Leaks Version Information via "Server" HTTP Response Header Field | 10036 | Low (High) | /part1_correct | GET |  |  |
| Session Management Response Identified | 10112 | Informational (Medium) | /part1_correct | POST | session |  |
| Session Management Response Identified | 10112 | Informational (Medium) | /part1_correct | POST | session |  |
| Authentication Request Identified | 10111 | Informational (Low) | /part1_vulnerable | GET | v_username |  |
| Authentication Request Identified | 10111 | Informational (Low) | /part1_vulnerable | POST | v_username |  |
| Authentication Request Identified | 10111 | Informational (Low) | /part1_vulnerable | POST | v_username |  |
| Content Security Policy (CSP) Header Not Set | 10038 | Medium (High) | /part1_vulnerable | GET |  |  |
| Cross Site Scripting (Reflected) | 40012 | High (Medium) | /part1_vulnerable | GET | v_username | <scrIpt>alert(1);</scRipt> |
| Cross Site Scripting (Reflected) | 40012 | High (Medium) | /part1_vulnerable | POST | v_username | <scrIpt>alert(1);</scRipt> |
| Cross Site Scripting (Reflected) | 40012 | High (Medium) | /part1_vulnerable | POST | v_username | <scrIpt>alert(1);</scRipt> |
| GET for POST | 10058 | Informational (High) | /part1_vulnerable | GET |  |  |
| GET for POST | 10058 | Informational (High) | /part1_vulnerable | GET |  |  |
| Information Disclosure - Sensitive Information in URL | 10024 | Informational (Medium) | /part1_vulnerable | GET | v_password |  |
| Information Disclosure - Sensitive Information in URL | 10024 | Informational (Medium) | /part1_vulnerable | GET | v_username |  |
| SQL Injection | 40018 | High (Low) | /part1_vulnerable | GET | v_password | ' |
| SQL Injection | 40018 | High (Low) | /part1_vulnerable | GET | v_username | ' |
| SQL Injection | 40018 | High (Low) | /part1_vulnerable | POST | v_password | ' |
| SQL Injection | 40018 | High (Low) | /part1_vulnerable | POST | v_password | ' |
| SQL Injection | 40018 | High (Low) | /part1_vulnerable | POST | v_username | ' |
| SQL Injection | 40018 | High (Low) | /part1_vulnerable | POST | v_username | ' |
| Server Leaks Version Information via "Server" HTTP Response Header Field | 10036 | Low (High) | /part1_vulnerable | GET |  |  |
| CSP: Failure to Define Directive with No Fallback | 10055 | Medium (High) | /part2_correct | GET | Content-Security-Policy |  |
| CSP: Failure to Define Directive with No Fallback | 10055 | Medium (High) | /part2_correct | POST | Content-Security-Policy |  |
| User Agent Fuzzer | 10104 | Informational (Medium) | /part2_correct | POST | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |
| Buffer Overflow | 30001 | Medium (Medium) | /part2_vulnerable | POST | v_text | fBYpNMxrWSCvIvTkXBHcZKynOsrgAptFSTVDRERDwJvYPAuoamKajcmJAubE |
| Cross Site Scripting (Persistent) | 40014 | High (Medium) | /part2_vulnerable | POST | c_text | </li><script>alert(1);</script><li> |
| Cross Site Scripting (Persistent) | 40014 | High (Medium) | /part2_vulnerable | POST | v_text | </li><script>alert(1);</script><li> |
| Cross Site Scripting (Persistent) | 40014 | High (Medium) | /part2_vulnerable | POST | v_username | </li><script>alert(1);</script><li> |
| Cross Site Scripting (Reflected) | 40012 | High (Medium) | /part2_vulnerable | POST | v_text | </li><scrIpt>alert(1);</scRipt><li> |
| Information Disclosure - Suspicious Comments | 10027 | Informational (Medium) | /part2_vulnerable | GET |  |  |
| Information Disclosure - Suspicious Comments | 10027 | Informational (Medium) | /part2_vulnerable | POST |  |  |
| Modern Web Application | 10109 | Informational (Medium) | /part2_vulnerable | GET |  |  |
| Modern Web Application | 10109 | Informational (Medium) | /part2_vulnerable | POST |  |  |
| SQL Injection | 40018 | High (Low) | /part2_vulnerable | POST | v_text | ' |
| User Agent Fuzzer | 10104 | Informational (Medium) | /part2_vulnerable | POST | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |
| Absence of Anti-CSRF Tokens | 10202 | Medium (Low) | /part3.html | GET |  |  |
| Content Security Policy (CSP) Header Not Set | 10038 | Medium (High) | /part3_correct | GET |  |  |
| GET for POST | 10058 | Informational (High) | /part3_correct | GET |  |  |
| Missing Anti-clickjacking Header | 10020 | Medium (Medium) | /part3_correct | GET | x-frame-options |  |
| SQL Injection | 40018 | High (Low) | /part3_correct | GET | c_author | Larry% |
| SQL Injection | 40018 | High (Low) | /part3_correct | GET | c_category_id | Programming% |
| SQL Injection | 40018 | High (Low) | /part3_correct | GET | c_name | perl% |
| Server Leaks Version Information via "Server" HTTP Response Header Field | 10036 | Low (High) | /part3_correct | GET |  |  |
| X-Content-Type-Options Header Missing | 10021 | Low (Medium) | /part3_correct | GET | x-content-type-options |  |
| X-Content-Type-Options Header Missing | 10021 | Low (Medium) | /part3_correct | POST | x-content-type-options |  |
| Buffer Overflow | 30001 | Medium (Medium) | /part3_vulnerable | GET | v_pricemax | oBfbvvwkycOtFgQctaGfDRkXSCfGmvBNcopkmhCFoKWEnkLdfXyELpsgnJHc |
| Buffer Overflow | 30001 | Medium (Medium) | /part3_vulnerable | GET | v_pricemin | ZqcDVijasAHFyUBKVWPAuyuJmWfTPqtqZluEKubRLhnwFOKDcMhUYSiqIbSZ |
| Buffer Overflow | 30001 | Medium (Medium) | /part3_vulnerable | POST | v_pricemax | rwsmrCufZwPktRaekBKWWVXCctQlHxYdhhdGOynmOmjdLTSLlPDQCSfUvZyH |
| Buffer Overflow | 30001 | Medium (Medium) | /part3_vulnerable | POST | v_pricemin | MiuWhyZZUiybrVmNREWSYweqqrSOZwfTNPDoFEheqBYcjPQcxLUpSrYIbIET |
| GET for POST | 10058 | Informational (High) | /part3_vulnerable | GET |  |  |
| Missing Anti-clickjacking Header | 10020 | Medium (Medium) | /part3_vulnerable | GET | x-frame-options |  |
| SQL Injection | 40018 | High (Low) | /part3_vulnerable | GET | v_author | ' |
| SQL Injection | 40018 | High (Low) | /part3_vulnerable | GET | v_category_id | ' |
| SQL Injection | 40018 | High (Low) | /part3_vulnerable | GET | v_name | ' |
| SQL Injection | 40018 | High (Low) | /part3_vulnerable | POST | v_author | ' |
| SQL Injection | 40018 | High (Low) | /part3_vulnerable | POST | v_category_id | ' |
| SQL Injection | 40018 | High (Low) | /part3_vulnerable | POST | v_name | ' |
| SQL Injection - PostgreSQL | 40018 | High (Medium) | /part3_vulnerable | GET | v_pricemax | ' |
| SQL Injection - PostgreSQL | 40018 | High (Medium) | /part3_vulnerable | GET | v_pricemin | ' |
| SQL Injection - PostgreSQL | 40018 | High (Medium) | /part3_vulnerable | POST | v_pricemax | ' |
| SQL Injection - PostgreSQL | 40018 | High (Medium) | /part3_vulnerable | POST | v_pricemin | ' |
| SQL Injection - PostgreSQL (Time Based) | 40022 | High (Medium) | /part3_vulnerable | GET | v_pricemax | case when cast(pg_sleep(15) as varchar) > '' then 0 else 1 e |
| SQL Injection - PostgreSQL (Time Based) | 40022 | High (Medium) | /part3_vulnerable | GET | v_pricemin | case when cast(pg_sleep(15) as varchar) > '' then 0 else 1 e |
| X-Content-Type-Options Header Missing | 10021 | Low (Medium) | /part3_vulnerable | GET | x-content-type-options |  |
| Absence of Anti-CSRF Tokens | 10202 | Medium (Low) | /register | POST |  |  |
| SQL Injection | 40018 | High (Low) | /register | POST | r_username | ZAP' AND '1'='1 |
| Content Security Policy (CSP) Header Not Set | 10038 | Medium (High) | /robots.txt | GET |  |  |
| Server Leaks Version Information via "Server" HTTP Response Header Field | 10036 | Low (High) | /robots.txt | GET |  |  |
