'use strict';
/* ════════════════════════════════════════════════════════════
   NeuroTrap CADN — Global Threat Map reference data
   Country centroids + color palettes. No random/simulated-traffic
   generators here — every event plotted on the map is real.
   Loaded before threatmap.js.
════════════════════════════════════════════════════════════ */

// [code, name, lat, lon] — used to resolve a country name/code to a fallback
// centroid when an event's own lat/lon is missing, and to render flags/labels.
// This is the PRIMARY geo-resolution path (not a last-resort fallback) — country
// name is reliably available from attacker_profiles without any external API
// call, so plotting by country centroid keeps the map working even when
// ip-api.com is unreachable/rate-limited. Coordinates mirror src/api/app.py's
// _COUNTRY_COORDS — keep both in sync if you add/change an entry.
const TMAP_COUNTRIES = [
  ['NL','Netherlands',52.3,4.7],['PL','Poland',52.0,19.0],['SE','Sweden',62.0,15.0],
  ['DE','Germany',51.0,10.0],['VN','Vietnam',16.0,108.0],['KR','South Korea',37.0,127.5],
  ['US','United States',39.8,-98.5],['CN','China',35.0,105.0],['LT','Lithuania',55.0,24.0],
  ['FR','France',46.0,2.0],['HK','Hong Kong',22.3,114.2],['IT','Italy',42.8,12.5],
  ['MX','Mexico',23.6,-102.5],['GB','United Kingdom',54.0,-2.0],['RU','Russia',60.0,90.0],
  ['IN','India',20.6,79.0],['BR','Brazil',-14.2,-51.9],['JP','Japan',36.2,138.2],
  ['AU','Australia',-25.3,133.8],['CA','Canada',56.1,-106.3],['ID','Indonesia',-0.8,113.9],
  ['TR','Turkey',39.0,35.0],['IR','Iran',32.4,53.7],['CO','Colombia',4.6,-74.1],
  ['AR','Argentina',-38.4,-63.6],['EG','Egypt',26.8,30.8],['TH','Thailand',15.9,100.9],
  ['TW','Taiwan',23.7,121.0],['SG','Singapore',1.35,103.8],['MY','Malaysia',4.2,101.9],
  ['PH','Philippines',12.9,121.8],['PK','Pakistan',30.4,69.3],['BD','Bangladesh',23.7,90.4],
  ['NG','Nigeria',9.1,8.7],['ZA','South Africa',-30.6,22.9],['KE','Kenya',-0.02,37.9],
  ['IL','Israel',31.0,34.8],['AE','United Arab Emirates',23.4,53.8],['SA','Saudi Arabia',23.9,45.1],
  // Supplementary coverage beyond the primary table above.
  ['UA','Ukraine',48.4,31.2],['RO','Romania',45.9,25.0],['BG','Bulgaria',42.7,25.5],
  ['CZ','Czechia',49.8,15.5],['HU','Hungary',47.2,19.5],['GR','Greece',39.1,21.8],
  ['PT','Portugal',39.4,-8.2],['BE','Belgium',50.5,4.5],['CH','Switzerland',46.8,8.2],
  ['AT','Austria',47.5,14.6],['IE','Ireland',53.4,-8.2],['FI','Finland',61.9,25.7],
  ['NO','Norway',60.5,8.5],['DK','Denmark',56.3,9.5],['CL','Chile',-35.7,-71.5],
  ['PE','Peru',-9.2,-75.0],['VE','Venezuela',6.4,-66.6],['KZ','Kazakhstan',48.0,66.9],
  ['BY','Belarus',53.7,27.9],['MA','Morocco',31.8,-7.1],['GH','Ghana',7.9,-1.0],
  ['IQ','Iraq',33.2,43.7],['JO','Jordan',30.6,36.2],['LK','Sri Lanka',7.9,80.8],
  ['NP','Nepal',28.4,84.1],['MM','Myanmar',21.9,95.9],['KH','Cambodia',12.6,105.0],
  ['MN','Mongolia',46.9,103.8],['KP','North Korea',40.3,127.5],['NZ','New Zealand',-41.0,174.9],
  ['EE','Estonia',58.6,25.0],['LV','Latvia',56.9,24.6],['RS','Serbia',44.0,21.0],
  ['HR','Croatia',45.1,15.2],['SK','Slovakia',48.7,19.7],['SI','Slovenia',46.1,14.8],
  ['CU','Cuba',21.5,-77.8],['ES','Spain',40.5,-3.7],
];

const TMAP_COUNTRY_BY_CODE = Object.fromEntries(
  TMAP_COUNTRIES.map(([code,name,lat,lon]) => [code, {code,name,lat,lon}])
);
const TMAP_COUNTRY_BY_NAME = Object.fromEntries(
  TMAP_COUNTRIES.map(([code,name,lat,lon]) => [name.toLowerCase(), {code,name,lat,lon}])
);

function tmapFlag(code) {
  if (!code || code.length !== 2) return '🏳️';
  return String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1F1E0 - 65 + c.charCodeAt(0)));
}

// Severity palette — used when coloring by event severity.
const TMAP_SEVERITY_COLORS = { critical:'#FF1744', high:'#FF1744', medium:'#FF9100', low:'#FFD600' };
function tmapSeverityColor(sev) {
  return TMAP_SEVERITY_COLORS[(sev||'low').toLowerCase()] || TMAP_SEVERITY_COLORS.low;
}

// Honeypot/sensor port -> { label, color } — primary coloring scheme, since
// every event on this map is a real hit against one of these listening ports.
const TMAP_PORT_META = {
  22:   { label: 'SSH',    color: '#FF1744' },
  23:   { label: 'Telnet', color: '#E040FB' },
  21:   { label: 'FTP',    color: '#FFD600' },
  80:   { label: 'HTTP',   color: '#FF9100' },
  443:  { label: 'HTTPS',  color: '#00E5FF' },
  3306: { label: 'MySQL',  color: '#76FF03' },
  6379: { label: 'Redis',  color: '#FF6E40' },
  2375: { label: 'Docker', color: '#448AFF' },
  445:  { label: 'SMB',    color: '#448AFF' },
  1433: { label: 'MSSQL',  color: '#76FF03' },
  3389: { label: 'RDP',    color: '#00E5FF' },
  5900: { label: 'VNC',    color: '#FF6E40' },
};
function tmapPortMeta(port) {
  return TMAP_PORT_META[port] || { label: port ? ('port ' + port) : '?', color: '#8a8a8a' };
}

const TMAP_SENSOR_PORTS = { ssh: 22, http: 80, ftp: 21, telnet: 23 };
