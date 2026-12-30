package main

import (
	"sort"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/miekg/dns"
)

var performanceCounter = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
var performanceFrequency = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")

func counter() int64 {
	var n int64
	performanceCounter.Call(uintptr(unsafe.Pointer(&n)))
	return n
}

// Misst den gesamten lokalen UDP-/TCP-Weg ohne Verkehr zu öffentlichen Resolvern.
func BenchmarkLocalDNS(b *testing.B) {
	var frequency int64
	performanceFrequency.Call(uintptr(unsafe.Pointer(&frequency)))
	if frequency <= 0 {
		b.Fatal("performance counter unavailable")
	}
	for _, tc := range []struct {
		name, network, domain string
		reuse, apps           bool
	}{
		{"udp-warm", "udp", "example.com", true, false},
		{"udp-warm-apps", "udp", "example.com", true, true},
		{"tcp-warm", "tcp", "example.com", true, false},
		{"udp-blocked", "udp", "ads.example", true, false},
		{"udp-new-socket", "udp", "example.com", false, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			f := newFake(b, normalAnswers)
			s, addr := server(b, nil, "||ads.example.^", f)
			if tc.apps {
				s.apps = newApps()
			} else {
				s.apps = nil
			}
			client := &dns.Client{Net: tc.network, Timeout: time.Second}
			q := question(dns.Fqdn(tc.domain), dns.TypeA)
			var conn *dns.Conn
			if tc.reuse {
				var err error
				conn, err = client.Dial(addr)
				if err != nil {
					b.Fatal(err)
				}
				defer conn.Close()
			}
			calls := 0
			exchange := func() (*dns.Msg, error) {
				if conn != nil {
					if tc.network == "tcp" && calls == 100 {
						conn.Close()
						var err error
						conn, err = client.Dial(addr)
						if err != nil {
							return nil, err
						}
						calls = 0
					}
					calls++
					m, _, err := client.ExchangeWithConn(q, conn)
					return m, err
				}
				m, _, err := client.Exchange(q, addr)
				return m, err
			}
			if _, err := exchange(); err != nil {
				b.Fatal(err)
			}
			times := make([]int64, b.N)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				start := counter()
				m, err := exchange()
				times[i] = (counter() - start) * 1_000_000_000 / frequency
				if err != nil || m == nil {
					b.Fatalf("local DNS: %v", err)
				}
			}
			b.StopTimer()
			sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
			if len(times) > 0 {
				b.ReportMetric(float64(times[len(times)/2]), "p50-ns")
				b.ReportMetric(float64(times[(len(times)*95-1)/100]), "p95-ns")
				b.ReportMetric(float64(times[(len(times)*99-1)/100]), "p99-ns")
				b.ReportMetric(float64(times[len(times)-1]), "max-ns")
				for _, threshold := range []struct {
					ns   int64
					name string
				}{{100_000, "under100us-%"}, {250_000, "under250us-%"}, {500_000, "under500us-%"}, {1_000_000, "under1ms-%"}} {
					count := sort.Search(len(times), func(i int) bool { return times[i] > threshold.ns })
					b.ReportMetric(100*float64(count)/float64(len(times)), threshold.name)
				}
			}
		})
	}
}
