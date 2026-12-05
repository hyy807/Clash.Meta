package main

import (
	"fmt"
	"net"
	"runtime"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/component/mmdb"
)

func snap(tag string) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("%-22s heap=%dMB inuse=%dMB stack=%dMB other=%dMB\n",
		tag, m.HeapAlloc>>20, m.HeapInuse>>20, m.StackInuse>>20, m.OtherSys>>20)
}

func main() {
	C.SetHomeDir("/tmp/geohome")
	snap("baseline")

	t0 := time.Now()
	r := mmdb.IPInstance()
	fmt.Println("geoip codes:", r.LookupCode(net.ParseIP("8.8.8.8")), "in", time.Since(t0).Round(time.Millisecond))
	snap("after IPInstance")

	a := mmdb.ASNInstance()
	asn, org := a.LookupASN(net.ParseIP("8.8.8.8"))
	fmt.Printf("asn=%s org=%s\n", asn, org)
	snap("after ASNInstance")

	runtime.GC()
	snap("after GC")
}
