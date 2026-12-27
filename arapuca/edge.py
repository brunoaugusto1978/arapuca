"""Writes the configuration that sends agents to the snare and everybody else to the application.

One description of what to match, one small writer per server.
"""
from .signals import DEFAULT_LURES, SIGNATURES, any_of

TOOLS = any_of(SIGNATURES['tool_names'])
VALUES = '|'.join(v.replace('.', r'\.') for v in SIGNATURES['impossible_values'])
LURES = '^/(?:' + '|'.join(x[1:].replace('.', r'\.') for x in DEFAULT_LURES) + '|backup(?:/.*)?)$'
MANUALS = r'\.(?:js|css)\.map$|^/(?:swagger|redoc)(?:/|$)|/(?:swagger-ui(?:\.html)?|api-docs(?:\.ya?ml)?|(?:openapi|swagger)\.(?:json|ya?ml))(?:/|$)'
NOTE = '''Made by: python3 -m arapuca edge {0}
Before use: /.env and its copies, /.git, /.aws/credentials and /backup must not be real paths of yours.
Behind a CDN, configure its address ranges as trusted first, or every visitor will look like the CDN.'''


def note(server, mark='#'):
    return '\n'.join(f'{mark} {line}' for line in NOTE.format(server).splitlines()) + '\n'


def nginx(app, snare, folder):
    log = ', '.join(f'"{k}":"{v}"' for k, v in dict(when='$time_iso8601', client='$remote_addr', method='$request_method', target='$request_uri', status='$status',
                                                    agent='$http_user_agent', sec_fetch_site='$http_sec_fetch_site', session='$arapuca_session').items())
    proxy = '        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_pass http://$arapuca_to;\n'
    return {'http.conf': note('nginx') + f'''# Include inside http {{ }}. CDN: set_real_ip_from <range>; real_ip_header X-Forwarded-For; real_ip_recursive on;
geo $arapuca_held {{ default 0; include {folder}/held.map; }}
map $http_user_agent $arapuca_tool {{ default 0; "~*{TOOLS}" 1; }}
map $request_uri $arapuca_value {{ default 0; "~*{VALUES}" 1; }}
map $uri $arapuca_lure {{ default 0; "~*{LURES}" 1; }}
map $arapuca_held$arapuca_tool$arapuca_value$arapuca_lure $arapuca_to {{ default arapuca_snare; 0000 arapuca_app; }}
map $cookie_session $arapuca_session {{ default ""; "~^(?<begin>[\\w-]{{8}})[\\w-]{{16,}}" $begin; }}  # 8 characters: joins addresses, opens nothing
upstream arapuca_app {{ server {app}; }}
upstream arapuca_snare {{ server {snare}; }}
limit_req_zone $binary_remote_addr zone=arapuca:20m rate=20r/s;
limit_req_status 429;
log_format arapuca escape=json '{{{log}}}';
''', 'server.conf': note('nginx') + f'''# Include inside server {{ }}.
    access_log /var/log/nginx/arapuca.json arapuca;
    location ~* "{MANUALS}" {{
        if ($arapuca_to = arapuca_app) {{ return 404; }}
{proxy}    }}
    location / {{
        limit_req zone=arapuca burst=60 nodelay;
{proxy}    }}
'''}


def apache(app, snare, folder):
    log = ','.join(f'\\"{k}\\":\\"{v}\\"' for k, v in dict(when='%{sec}t', client='%a', method='%m', target='%U%q', status='%>s', agent='%{User-Agent}i', sec_fetch_site='%{Sec-Fetch-Site}i').items())
    return {'vhost.conf': note('apache') + f'''# Include inside <VirtualHost>. Modules: rewrite proxy proxy_http headers. CDN: mod_remoteip.
# Apache does not limit requests per visitor: do that in the CDN, the balancer or mod_evasive.
RequestHeader unset X-Forwarded-For early
RewriteEngine On
RewriteMap held "txt:{folder}/held.map"
RewriteCond "%{{HTTP_USER_AGENT}}" "{TOOLS}" [NC,OR]
RewriteCond "%{{THE_REQUEST}}" "{VALUES}" [NC,OR]
RewriteCond "%{{REQUEST_URI}}" "{LURES}" [NC,OR]
RewriteCond "${{held:%{{REMOTE_ADDR}}|0}}" "^1"
RewriteRule "^/(.*)" "http://{snare}/$1" [P,L]
RewriteRule "{MANUALS}" "-" [NC,R=404,L]
RewriteRule "^/(.*)" "http://{app}/$1" [P,L]
LogFormat "{{{log}}}" arapuca
CustomLog "/var/log/apache2/arapuca.json" arapuca
'''}


def haproxy(app, snare, folder):
    log = ','.join([r'"when":%Ts', '"client":"%ci"', '"method":"%HM"', '"target":"%[capture.req.uri,json(utf8s)]"', '"status":%ST', '"agent":"%[capture.req.hdr(0),json(utf8s)]"',
                    '"sec_fetch_site":"%[capture.req.hdr(1),json(utf8s)]"'])
    return {'frontend.cfg': note('haproxy') + f'''# Lines for your own `frontend` section, then two backends and a table. Needs a `log` line in global.
#frontend www
    http-request del-header X-Forwarded-For
    option forwardfor
    http-request capture req.hdr(User-Agent) len 300
    http-request capture req.hdr(Sec-Fetch-Site) len 16
    log-format '{{{log}}}'
    http-request track-sc0 src table arapuca_rate
    http-request deny deny_status 429 if {{ sc_http_req_rate(0) gt 200 }}
    acl arapuca src -f {folder}/held.txt
    acl arapuca req.hdr(User-Agent) -m reg -i "{TOOLS.replace(chr(92), chr(92) * 2).replace('$', chr(92) + '$')}"
    acl arapuca url -m reg -i "{VALUES.replace(chr(92), chr(92) * 2)}"
    acl arapuca path -m reg -i "{LURES.replace(chr(92), chr(92) * 2).replace('$', chr(92) + '$')}"
    acl manual path -m reg -i "{MANUALS.replace(chr(92), chr(92) * 2).replace('$', chr(92) + '$')}"
    http-request return status 404 if manual !arapuca
    use_backend arapuca_snare if arapuca
    default_backend arapuca_app
''', 'backends.cfg': note('haproxy') + f'''backend arapuca_rate
    stick-table type ipv6 size 200k expire 10m store http_req_rate(10s)
backend arapuca_app
    server app {app}
backend arapuca_snare
    server snare {snare}
'''}


def caddy(app, snare, folder):
    values = VALUES.replace('\\', '\\\\')
    return {'site.caddy': note('caddy') + f'''# Import inside your site block. CDN: `trusted_proxies` in the global options. Limits per visitor need a plugin.
import {folder}/held.caddy*
@tool header_regexp User-Agent `(?i){TOOLS}`
handle @tool {{
	reverse_proxy {snare}
}}
@value expression `{{http.request.orig_uri}}.matches("(?i){values}")`
handle @value {{
	reverse_proxy {snare}
}}
@lure path_regexp `(?i){LURES}`
handle @lure {{
	reverse_proxy {snare}
}}
@manual path_regexp `(?i){MANUALS}`
handle @manual {{
	respond 404
}}
handle {{
	reverse_proxy {app}
}}
'''}


def lighttpd(app, snare, folder):
    def to(address):
        host, port = address.rsplit(':', 1)
        return f'proxy.server = ("" => (("host" => "{host}", "port" => {port})))'
    return {'arapuca.conf': note('lighttpd') + f'''# Modules: mod_access mod_proxy. It cannot limit visitors by itself.
{to(app)}
proxy.forwarded = ("for" => 1, "proto" => 1)
$HTTP["useragent"] =~ "(?i){TOOLS}" {{ {to(snare)} }}
$HTTP["querystring"] =~ "(?i){VALUES}" {{ {to(snare)} }}
$HTTP["url"] =~ "(?i){LURES}|{VALUES}" {{ {to(snare)} }}
include "{folder}/held.lighttpd"
$HTTP["url"] =~ "(?i){MANUALS}" {{ url.access-deny = ("") }}
'''}


def traefik(app, snare, folder):
    return {'arapuca.yml': note('traefik') + f'''# Dynamic configuration. Point providers.file.directory at a folder with this file and held.traefik.yml.
# CDN: forwardedHeaders.trustedIPs. Impossible values are matched in the path only, not in the query.
http:
  routers:
    arapuca-snare:
      rule: 'HeaderRegexp(`User-Agent`, `(?i){TOOLS}`) || PathRegexp(`(?i){LURES}|{VALUES}`)'
      priority: 3000
      service: arapuca-decoy
    arapuca-manual:
      rule: 'PathRegexp(`(?i){MANUALS}`)'
      priority: 2000
      service: arapuca-nothing
    arapuca-app:
      rule: 'PathPrefix(`/`)'
      priority: 1
      middlewares: [arapuca-rate]
      service: arapuca-app
  middlewares:
    arapuca-rate:
      rateLimit: {{average: 20, burst: 60}}
  services:
    arapuca-app:
      loadBalancer: {{servers: [{{url: 'http://{app}'}}]}}
    arapuca-decoy:
      loadBalancer: {{servers: [{{url: 'http://{snare}'}}]}}
    arapuca-nothing:
      loadBalancer: {{servers: []}}
'''}


SERVERS = dict(nginx=nginx, apache=apache, haproxy=haproxy, caddy=caddy, lighttpd=lighttpd, traefik=traefik)
