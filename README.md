Flag	Purpose
target	Base URL, e.g. http://testphp.vulnweb.com
'-m, --modules	One or comma-separated module names / all (however the framework registers them)
'--timeout / --retries	Per-request socket timeout and retry count
'--proxy	Route traffic through Burp (http://127.0.0.1:8080)
'--insecure	Skip TLS verification (self-signed targets)
'--user-agent / --cookie	Session/auth material for authenticated scanning
'--output	Write results to a file (JSON/MD/TXT depending on implementation)
'--callback-host / --callback-port	OOB listener address for blind SSRF / blind RCE / log4shell / XXE
'--bind-host	Local address to bind the listener on when it hosts the callback itself
'--server-callback	Use a remote/self-hosted callback server instead of a local bind
'--shell-path	Remote path for a dropped webshell (upload/RCE module)
'--traversal-depth	How many ../ levels to climb in the traversal module
'--wait	Seconds to wait for out-of-band callbacks before giving up
'--check-only	Detection/verification only, no exploitation or file drops
