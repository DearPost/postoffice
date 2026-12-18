package office

import (
	"context"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/protocol/go/dearpost"
)

// handleStream serves GET /v0/stream (PROTOCOL.md, section 9.6): stored items
// first, then new ones as they arrive. The device acknowledges each item
// after it has stored it.
func (o *Office) handleStream(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sc := &streamConn{
		address:  a.address,
		deviceID: a.deviceID,
		wake:     make(chan struct{}, 1),
		direct:   make(chan dearpost.InboxItem, 4),
		cancel:   cancel,
	}
	o.hub.add(sc)
	defer o.hub.remove(sc)

	go func() {
		defer cancel()
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m dearpost.StreamMessage
			if dearpost.Unmarshal(data, &m) != nil || m.T != dearpost.StreamAck || m.Ack == nil {
				continue
			}
			if err := o.ack(ctx, a, *m.Ack); err != nil {
				o.log.Warn("stream ack", "err", err)
			}
		}
	}()

	send := func(m dearpost.StreamMessage) error {
		wctx, wcancel := context.WithTimeout(ctx, 30*time.Second)
		defer wcancel()
		return c.Write(wctx, websocket.MessageBinary, dearpost.MustMarshal(m))
	}
	sent := map[string]bool{}
	flush := func() error {
		items, err := o.pendingItems(ctx, a.deviceID)
		if err != nil {
			return err
		}
		for _, it := range items {
			k := it.Kind + string(it.ID())
			if sent[k] {
				continue
			}
			sent[k] = true
			if err := send(dearpost.StreamMessage{T: dearpost.StreamItem, Item: &it}); err != nil {
				return err
			}
		}
		if n, err := o.store.OneTimeCount(ctx, a.deviceID); err == nil && n < 20 {
			return send(dearpost.StreamMessage{T: dearpost.StreamPrekeysLow, Count: n})
		}
		return nil
	}
	if err := flush(); err != nil {
		return
	}
	ping := time.NewTicker(45 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			c.Close(websocket.StatusNormalClosure, "")
			return
		case <-sc.wake:
			if err := flush(); err != nil {
				return
			}
		case it := <-sc.direct:
			if err := send(dearpost.StreamMessage{T: dearpost.StreamItem, Item: &it}); err != nil {
				return
			}
		case <-ping.C:
			pctx, pcancel := context.WithTimeout(ctx, 15*time.Second)
			err := c.Ping(pctx)
			pcancel()
			if err != nil {
				return
			}
		}
	}
}
