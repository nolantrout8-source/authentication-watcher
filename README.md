# authentication-watcher
I built authwatch to catch break-in attempts in SSH logs. It's a small Python tool that flags repeated failed logins, password spraying and suspicious successful logins after a string of failures. I tested it on real server logs, where it raised alerts for 9 different IP addresses.

It only needs Python, with no extra packages.

I tested it on OpenSSH_2k.log, a 2,000-line sample of real server logs from Loghub. Loghub is free for research and academic work. If you use the 
data, link to the repository and cite Zhu et al., "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics" (ISSRE 2023).


curl -O https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
python authwatch.py OpenSSH_2k.log
python -m unittest

* authwatch raised 12 alerts across 9 of those addresses.
* One address, 183.62.140.253, was behind 286 of the lines, more than half.
* No alerts for a successful login after repeated failures.

An alert means the activity crossed a threshold. The data isn't labeled, so I can't say how accurate the tool is or how many attacks it missed.
Where it falls short

* It skips "message repeated" lines, so it undercounts some attempts.
* By default it needs 5 failures (or 4 usernames) within 5 minutes, so slow attacks can slip through.
* It looks at each IP separately and won't connect an attack spread across many.

What I'd try next

* Count the repeated messages.
* Catch attackers who spread attempts out over hours.
* Test on logs where I know which activity is an attack.
