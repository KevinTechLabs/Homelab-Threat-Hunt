-- Which alert levels are most common?
SELECT level, SUM(alerts) AS total FROM alerts GROUP BY level ORDER BY total DESC;


-- Which machines generate the most alerts? (LOWER merges WIN11-LAB and win11-lab)
SELECT LOWER(agent) AS machine, SUM(alerts) AS total
FROM alerts
GROUP BY LOWER(agent)
ORDER BY total DESC;

-- Which network zones make the most DNS lookups per client?
SELECT zone, lookups / clients AS per_client
FROM zones
ORDER BY per_client DESC;

-- What do the servers look up most, and how many clients are in that zone?
SELECT dns.domain, dns.lookups, zones.clients
FROM dns
JOIN zones ON dns.zone = zones.zone
WHERE dns.zone = 'Servers'
ORDER BY dns.lookups DESC
LIMIT 5;
