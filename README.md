# Azure SOC Lab: Honeypot and SIEM Monitoring with Microsoft Sentinel

A hands-on security operations lab in which I deployed an internet-exposed Windows Server honeypot in Microsoft Azure, forwarded its security logs to a Log Analytics workspace and Microsoft Sentinel, enriched failed logins with geolocation data, and visualized real-world attack traffic on a map.

**Tools:** Microsoft Azure, Microsoft Sentinel, Log Analytics, Kusto Query Language (KQL), Windows Server 2025 Datacenter: Azure Edition

> Lab walkthrough followed: "Cyber Home Lab from ZERO and Catch Attackers! Free, Easy, and REAL (Microsoft Sentinel 2025)" by Josh Madakor: https://www.youtube.com/watch?v=g5JL2RIbThM

---

## Objective

Build a small, low-cost SOC environment to practice what a security analyst does day to day: collect logs, query them, enrich them with context, and turn raw events into something a person can read and act on.

## Architecture

| Component | Details |
|---|---|
| Resource group | `RG-SOC-LAB` |
| Honeypot VM | `CORP-NET-WEST-1`, Windows Server 2025 Datacenter: Azure Edition, NA WEST-1 |
| Exposure | Deliberately opened to the internet so attackers can find it |
| Log repository | Log Analytics workspace `LAW-SOC-LAB`, with the VM connected to it |
| SIEM | Microsoft Sentinel enabled on the workspace |
| Enrichment | Geolocation data uploaded as a Sentinel watchlist (`geoip`) and joined to failed logins with `ipv4_lookup` |
| Visualization | Sentinel workbook map, colored as a heatmap by failure count |

## What I Did

1. Created an Azure subscription and a resource group for the lab.
2. Deployed a Windows Server virtual machine and opened it to the internet to act as a honeypot.
3. Reviewed the raw Windows security logs directly on the VM to see what a failed login looks like at the source.
4. Created a Log Analytics workspace to act as a central log repository.
5. Connected the VM to the workspace so its logs were forwarded automatically.
6. Wrote KQL queries against the `SecurityEvent` table to find failed logins (Event ID 4625).
7. Uploaded geolocation data to Sentinel as a watchlist and used `ipv4_lookup` to enrich each failed login with the attacker's city, country, latitude and longitude.
8. Inspected the enriched logs to see where the attackers were connecting from.
9. Let the honeypot collect data, then built a workbook map that sizes and colors locations by number of failed attempts.

## Results

### Attack Map

![Attack map showing the sources of failed login attempts against the honeypot](./attack-map.png)

*Source locations of failed login attempts against the honeypot, colored by failure count.*

**Findings:**

- Total failed login attempts: **1000+**
- Top source locations by failed attempts: **New York, United States (about 4.84K); Düsseldorf, Germany (about 1.69K); Münster, Germany (463); Angra do Heroísmo, Portugal (462); Sydney, Australia (363); Dakar, Senegal (359)**
- Attempts came from multiple continents, including North America, Europe, Africa, Asia and Australia.
- Most-targeted usernames: **admin**

### KQL Query

This query finds failed Windows logins (Event ID 4625), enriches each source IP with geolocation data from the `geoip` watchlist, and counts failures per location so they can be plotted:

```kql
let GeoIPDB_FULL = _GetWatchlist("geoip");
let WindowsEvents = SecurityEvent;
WindowsEvents
| where EventID == 4625
| order by TimeGenerated desc
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| summarize FailureCount = count() by IpAddress, latitude, longitude, cityname, countryname
| project FailureCount, AttackerIp = IpAddress, latitude, longitude, city = cityname, country = countryname, friendly_location = strcat(cityname, " (", countryname, ")");
```

![KQL query and results in Microsoft Sentinel](./kql-query.png)
![pt2](./image (3).png)

*What the query does:* It reads the Windows `SecurityEvent` table and keeps only failed logons (`EventID == 4625`). It then matches each source IP against the `geoip` watchlist with `ipv4_lookup` to add city, country and coordinates. Finally it counts failures per IP and location and builds a readable `friendly_location` label for the map.

## Challenges and Troubleshooting

- **VM size unavailable:** Creating the VM failed with the error `SkuNotAvailable`. The requested size, `Standard_D2s_v5`, was not available in `westus2` because of capacity restrictions, and the size list was greyed out. I resolved it by changing the region and picking an available size.
- **Image choice:** I used a Windows Server image rather than a Windows desktop image because the desktop image prevented me from selecting a valid VM size. The logging, queries and map worked the same way.
- **Resource group and region:** I confirmed that a VM can sit in a different region than its resource group, so the lab could stay in one group while the VM used a region with capacity.
- **Geolocation accuracy:** In the raw results, a single source IP sometimes appeared with more than one location, likely because it matched more than one entry in the geolocation data. Summarizing by IP and coordinates kept the counts usable, but IP geolocation is approximate and should not be treated as exact.

## Key Takeaways

- The honeypot logged thousands of failed logins from many countries, which shows how quickly an exposed Windows machine is targeted.
- Raw Windows logs show that a login failed but say little about where it came from. Enriching them with geolocation turned them into something actionable.
- KQL makes it practical to filter, extract and count events at scale instead of reading logs by hand.
- To defend a real system, I would restrict management ports with network rules or a VPN, require MFA, use account lockout policies, and alert on repeated failed logins.

## Next Steps

The source walkthrough ends with turning detections into Sentinel incidents. A natural follow-up is to write an analytics rule that alerts on repeated failed logins from a single source.

## Cost Management

Cloud resources bill while they exist, so after capturing the evidence I [deleted the entire `RG-SOC-LAB` resource group and confirmed in Cost Management that no new charges appeared].

## Skills Demonstrated

Cloud VM deployment, log collection and ingestion, SIEM configuration, KQL querying, data enrichment with watchlists, data visualization, threat observation, troubleshooting, cloud cost control.

---

*Sensitive details such as subscription IDs, account email addresses and the VM's public IP have been redacted from the screenshots.*
