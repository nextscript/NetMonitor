#!/bin/bash
# Tests bauen und in drei unabhängigen Gruppen gleichzeitig ausführen (niedrige Priorität)
cd "$(dirname "$0")"; export PATH="/c/Qt/6.10.3/msvc2022_64/bin:$PATH"
nice -n 19 cmd //c ".\\build.bat ${*:-tests} -- -k 0" > build.log 2>&1; rc=$?
grep -E 'error|warning C|FAILED' build.log | sort -u | cut -c1-260 | head -40; [ $rc = 0 ] || { tail -2 build.log; exit 1; }
[ -n "$SHOT" ] && { nice -n 10 timeout 45 build/NetMonitorDev.exe --shot "$SHOT" & }
run() { nice -n 19 timeout 55 build/tests.exe "${@:2}" -o build/t$1.txt,txt & }
run 1 ipText names languages truncatedAndRandom flowsAndProcesses geo config portRules permissions; run 2 windowsApi firewall fenceReal; run 4 adapterDiff adaptersReal; run 5 rtpDetection teamspeakDetection callEnvelopes diagLogic lineMath historyStore historyRetry gameModes redirectNat routerCaught routerBackpressure routerSocksLogin routerPrompt bloatLocal; run 6 lineReal diagReal; run 8 stabilityMath stabilityEvents stabilityExport stabilityLive; run a stabilityLoad; run b dnsTestLogic dnsTestRun dnsTestReal; run c updaterLogic homeBook homeMesh deviceKinds quotaLogic ruleBackup burstMath contactHistory socketStates; run d fenceRanges homeRouter; run e homeReal; run 7 shaperQueues shaperDynamic shaperFilter; run 3 routerDirectAndSocks routerPlainHttpAndPac routerBlocksAndNeverLeaks; wait
grep -hE '^(PASS|FAIL|SKIP|QINFO|Totals|QFATAL|QWARN|   )' build/t?.txt | grep -v 'TestCase()'
