-- Build the practice database: sqlite3 hunt.db < setup.sql
CREATE TABLE alerts (rule_id INT, level INT, agent TEXT, description TEXT, alerts INT);
CREATE TABLE zones (zone TEXT, clients INT, lookups INT);
CREATE TABLE dns (zone TEXT, client TEXT, domain TEXT, lookups INT, period_s REAL, jitter REAL);
.import --csv --skip 1 evidence/h8_high_severity_top50.csv alerts
.import --csv --skip 1 evidence/h10_dns_zones.csv zones
.import --csv --skip 1 evidence/h10_dns_regular_lookups.csv dns
