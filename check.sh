#!/bin/bash
# Tests bauen und in unabhängigen Gruppen, vier gleichzeitig, ausführen (niedrige Priorität)
cd "$(dirname "$0")"; export PATH="/c/Qt/6.10.3/msvc2022_64/bin:$PATH"
nice -n 19 cmd //c ".\\build.bat ${*:-tests uitests} -- -k 0" > build.log 2>&1; rc=$?
grep -E 'error|warning C|FAILED' build.log | sort -u | cut -c1-260 | head -40; [ $rc = 0 ] || { tail -2 build.log; exit 1; }
[ -n "$SHOT" ] && { nice -n 10 timeout 45 build/NetMonitorDev.exe --shot "$SHOT" & }
rm -f build/t?.txt # höchstens vier Gruppen gleichzeitig, der Rechner soll benutzbar bleiben
xargs -P 4 -L 1 bash -c 'x=tests; case $0 in u|v|w) x=uitests; export QT_QPA_PLATFORM=offscreen;; esac; nice -n 19 timeout 55 build/$x.exe "${@:1}" -o build/t$0.txt,txt' <<'G'
2 windowsApi firewall fenceReal
4 adapterDiff adaptersReal
8 stabilityMath stabilityMetrics hostsFile stabilityEvents stabilityExport stabilityLive
a stabilityLoad
b dnsTestLogic dnsTestRun dnsTestReal
e homeReal
f stabilityAfter
g stabilityAfterStop
1 ipText names languages truncatedAndRandom flowsAndProcesses geo config portRules goneRules permissions
5 rtpDetection teamspeakDetection callEnvelopes diagLogic lineMath historyStore historyRetry gameModes redirectNat routerCaught routerBackpressure routerSocksLogin routerPrompt bloatLocal
6 lineReal diagReal
c updaterLogic homeBook homeMesh deviceKinds quotaLogic ruleBackup burstMath shortEvents contactHistory socketStates
d fenceRanges homeRouter
7 shaperQueues shaperDynamic shaperFilter
3 routerDirectAndSocks routerPlainHttpAndPac routerBlocksAndNeverLeaks
h shortLive
i boxTarget boxNoGateway boxSwitch boxLogin
j boxPartial boxForeign boxLive
k pathStations pathVerdict pathJobs pathTrouble threatParser threatPlan threatLog threatUpdates threatFaults threatEngine threatEvents threatFetch threatReal
l pathReal
u nothingWithoutAsking sameFlowFromTableAndGraph severalConnectionsAsk graphCarriesEveryFlow protectedTargets
v silentTargetStaysOpen endedKeepsLastState closingStopsAndCacheHelps routeChangeMarksOutdated diagnosisKeepsPriority narrowAndWide
w threatTab threatFirstTime
G
grep -hE '^(PASS|FAIL|SKIP|QINFO|Totals|QFATAL|QWARN|   )' build/t?.txt | grep -v 'TestCase()'
