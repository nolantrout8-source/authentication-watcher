# authentication-watcher
I built authwatch to catch break-in attempts in SSH logs. It's a small Python tool that flags repeated failed logins, password spraying and suspicious successful logins after a string of failures. I tested it on real server logs, where it raised alerts for 9 different IP addresses.
