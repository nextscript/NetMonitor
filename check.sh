#!/bin/bash
# Tests bauen und in unabhängigen Gruppen, vier gleichzeitig, ausführen (niedrige Priorität)
cd "$(dirname "$0")"; export PATH="/c/Qt/6.10.3/msvc2022_64/bin:$PATH"
nice -n 19 cmd //c ".\\build.bat ${*:-tests uitests} -- -k 0" > build.log 2>&1; rc=$?
grep -E 'error|warning C|FAILED' build.log | sort -u | cut -c1-260 | head -40; [ $rc = 0 ] || { tail -2 build.log; exit 1; }
[ -n "$SHOT" ] && { nice -n 10 timeout 45 build/NetMonitorDev.exe --shot "$SHOT" & }
# fester Pfad für die Go-Tests: go test nimmt jedes Mal einen neuen, und die Firewall fragt dann wieder
(cd dns && nice -n 19 env GOMAXPROCS=4 go vet . && nice -n 19 env GOMAXPROCS=4 go test -p 4 -c -o ../build/dnstests.exe . && nice -n 19 env GOMAXPROCS=4 ../build/dnstests.exe -test.parallel 4 -test.count=1 -test.timeout 10m) > build/tgo.txt 2>&1 || { tail -30 build/tgo.txt; exit 1; }; tail -1 build/tgo.txt
rm -f build/t?.txt # höchstens vier Gruppen gleichzeitig, der Rechner soll benutzbar bleiben
xargs -P 4 -L 1 bash -c 'x=tests; case $0 in u|v|w|x|y) x=uitests; export QT_QPA_PLATFORM=offscreen;; A|B|C|D) x=uitests; export QT_QPA_PLATFORM=windows;; esac; nice -n 19 timeout 55 build/$x.exe "${@:1}" -o build/t$0.txt,txt' <<'G'
2 windowsApi firewall fenceReal dnsOnlyReal
4 adapterDiff adaptersReal
8 stabilityMath stabilityMetrics stabilityEvents stabilityExport stabilityLive
a stabilityLoad
b dnsTestLogic dnsTestRun dnsTestReal
e homeReal
f stabilityAfter
g stabilityAfterStop
1 ipText names languages truncatedAndRandom flowsAndProcesses geo config portRules goneRules movedProgram changingFolder permissions
5 rtpDetection teamspeakDetection callEnvelopes diagLogic lineMath historyStore historyRetry gameModes redirectNat routerCaught routerBackpressure routerSocksLogin routerPrompt bloatLocal
6 lineReal diagReal
c updaterLogic homeBook homeMesh deviceKinds quotaLogic ruleBackup storeFiles historyUpgrade migrateOld adblockFile burstMath shortEvents contactHistory socketStates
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
w threatTab threatFirstTime dnsMotion askGeometry askAnswers
x dnsWidget dnsWithoutService viewsRemembered
y dnsDashboard dnsRulesAndLists dnsResolversAndRest dnsAdaptive dnsOwnChoice dnsNumbers dnsBackup dnsApi
A askChangingFolder widgetMoveKeepsOrder dnsWideAndNarrow:de dnsWideAndNarrow:cs dnsWideAndNarrow:el dnsWideAndNarrow:en headerWidth:de headerWidth:cs headerWidth:el
B dnsWideAndNarrow:es dnsWideAndNarrow:fr dnsWideAndNarrow:it headerWidth:en headerWidth:es headerWidth:fr headerWidth:it
C dnsWideAndNarrow:nl dnsWideAndNarrow:pl dnsWideAndNarrow:pt headerWidth:nl headerWidth:pl headerWidth:pt
D dnsWideAndNarrow:ro dnsWideAndNarrow:ru dnsWideAndNarrow:tr headerWidth:ro headerWidth:ru headerWidth:tr
G
grep -hE '^(PASS|FAIL|SKIP|QINFO|Totals|QFATAL|QWARN|   )' build/t?.txt | grep -v 'TestCase()'
bad=$(grep -L '^Totals' build/t?.txt); [ -z "$bad" ] || { echo "ABGESTÜRZT oder zu langsam: $bad"; exit 1; }
! grep -q '^FAIL' build/t?.txt
