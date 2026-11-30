package webhook

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/metrics"
)

// ErrDeliveryNotFound is returned by Bus.Get when no delivery has the given
// sequence (it never existed or retention discarded it).
var ErrDeliveryNotFound = errors.New("webhook delivery not found")

// SubscriberUser is the NATS username native clients authenticate as, with
// the configured auth token as the password. The subscriber user may create
// and manage consumers and read the stream, but may not publish into the
// webhook subject space or alter the stream: a token holder must not be
// able to forge "verified" deliveries or destroy the log.
const SubscriberUser = "subscriber"

// internalUser is the in-process identity ghp itself publishes with. Its
// password is random per process and never leaves memory.
const internalUser = "ghp"

// Bus is the embedded NATS JetStream server plus the in-process client ghp
// uses to publish verified deliveries and to serve subscribers.
type Bus struct {
	cfg    config.WebhooksNATSConfig
	logger *slog.Logger

	srv    *natsserver.Server
	nc     *nats.Conn
	js     jetstream.JetStream
	stream jetstream.Stream

	closeOnce sync.Once
}

// BusOptions carries the startup parameters NewBus needs beyond the NATS
// config section.
type BusOptions struct {
	// MaxPayloadBytes bounds a single published message. Set it to the
	// ingress body cap plus headroom for headers.
	MaxPayloadBytes int64
	// TLS, when non-nil and cfg.TLS is true, is served on the client
	// listener.
	TLS *tls.Config
}

// NewBus starts the embedded server, connects in-process, and ensures the
// delivery stream exists with the configured limits. It blocks until the
// server is ready to accept connections (or fails within a few seconds).
func NewBus(ctx context.Context, cfg config.WebhooksNATSConfig, opts BusOptions, logger *slog.Logger) (*Bus, error) {
	if logger == nil {
		logger = slog.Default()
	}
	so := &natsserver.Options{
		ServerName: "ghp-webhooks",
		JetStream:  true,
		StoreDir:   cfg.StoreDir,
		NoSigs:     true,
		NoLog:      false,
	}
	if opts.MaxPayloadBytes > 0 {
		// Leave headroom for headers above the HTTP body cap.
		so.MaxPayload = int32(opts.MaxPayloadBytes + 64*1024)
	}
	if cfg.Listen == "" {
		so.DontListen = true
	} else {
		host, portStr, err := net.SplitHostPort(cfg.Listen)
		if err != nil {
			return nil, fmt.Errorf("webhooks.nats.listen: %w", err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("webhooks.nats.listen port: %w", err)
		}
		so.Host = host
		so.Port = port
		if host == "" {
			so.Host = "0.0.0.0"
		}
	}
	// Authentication: two users rather than a single global token so that
	// external subscribers cannot publish or administer the stream. The
	// in-process connection authenticates as internalUser with a random
	// per-process password. When no listener is configured only the
	// internal user exists.
	internalPass, err := randomPassword()
	if err != nil {
		return nil, fmt.Errorf("generating internal NATS credential: %w", err)
	}
	so.Users = []*natsserver.User{{Username: internalUser, Password: internalPass}}
	if cfg.Listen != "" {
		if cfg.AuthToken == "" {
			return nil, errors.New("webhooks.nats.auth_token is required when webhooks.nats.listen is set")
		}
		so.Users = append(so.Users, &natsserver.User{
			Username:    SubscriberUser,
			Password:    cfg.AuthToken,
			Permissions: subscriberPermissions(cfg.SubjectPrefix),
		})
	}
	if cfg.TLS {
		if opts.TLS == nil {
			return nil, errors.New("webhooks.nats.tls is enabled but no TLS certificates are configured")
		}
		tcfg := opts.TLS.Clone()
		tcfg.NextProtos = nil // NATS is not HTTP; drop h2/http1.1 ALPN.
		so.TLSConfig = tcfg
		so.TLS = true
		so.TLSTimeout = 2
	}

	srv, err := natsserver.NewServer(so)
	if err != nil {
		return nil, fmt.Errorf("creating embedded NATS server: %w", err)
	}
	srv.SetLoggerV2(&slogNATSLogger{logger: logger.With("component", "nats")}, false, false, false)
	srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		srv.Shutdown()
		return nil, errors.New("embedded NATS server did not become ready within 10s")
	}

	nc, err := nats.Connect("",
		nats.InProcessServer(srv),
		nats.Name("ghp"),
		nats.MaxReconnects(-1),
		nats.UserInfo(internalUser, internalPass),
	)
	if err != nil {
		srv.Shutdown()
		return nil, fmt.Errorf("connecting to embedded NATS server: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		srv.Shutdown()
		return nil, fmt.Errorf("initialising JetStream: %w", err)
	}

	sc := jetstream.StreamConfig{
		Name:        cfg.Stream,
		Description: "GitHub webhook deliveries received by ghp",
		Subjects:    []string{cfg.SubjectPrefix + ".>"},
		Retention:   jetstream.LimitsPolicy,
		Storage:     jetstream.FileStorage,
		Discard:     jetstream.DiscardOld,
		MaxAge:      cfg.MaxAge,
		MaxBytes:    cfg.MaxBytes,
		Duplicates:  cfg.DedupeWindow,
	}
	if opts.MaxPayloadBytes > 0 {
		sc.MaxMsgSize = int32(opts.MaxPayloadBytes + 64*1024)
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := js.CreateOrUpdateStream(sctx, sc)
	if err != nil {
		nc.Close()
		srv.Shutdown()
		return nil, fmt.Errorf("ensuring JetStream stream %q: %w", cfg.Stream, err)
	}

	b := &Bus{cfg: cfg, logger: logger, srv: srv, nc: nc, js: js, stream: stream}
	logger.Info("webhook_bus_ready",
		"stream", cfg.Stream,
		"subject_prefix", cfg.SubjectPrefix,
		"store_dir", cfg.StoreDir,
		"listen", b.ListenAddr(),
	)
	return b, nil
}

// SubjectPrefix returns the configured subject prefix.
func (b *Bus) SubjectPrefix() string { return b.cfg.SubjectPrefix }

// StreamName returns the configured stream name.
func (b *Bus) StreamName() string { return b.cfg.Stream }

// ListenAddr returns the address native NATS clients can connect to, or ""
// when the server is in-process only.
func (b *Bus) ListenAddr() string {
	if b.cfg.Listen == "" {
		return ""
	}
	if addr := b.srv.Addr(); addr != nil {
		return addr.String()
	}
	return b.cfg.Listen
}

// ClientURL returns the nats:// (or tls://) URL for native clients, or "".
func (b *Bus) ClientURL() string {
	if b.cfg.Listen == "" {
		return ""
	}
	return b.srv.ClientURL()
}

// NumClients returns the number of connected native NATS clients, excluding
// ghp's own in-process connection.
func (b *Bus) NumClients() int {
	n := b.srv.NumClients() - 1
	if n < 0 {
		n = 0
	}
	return n
}

// Publish stores one delivery. msgID is used for JetStream deduplication
// within the configured window; the returned PubAck reports whether the
// server considered the message a duplicate.
func (b *Bus) Publish(ctx context.Context, subject string, header nats.Header, data []byte, msgID string) (*jetstream.PubAck, error) {
	msg := &nats.Msg{Subject: subject, Header: header, Data: data}
	var opts []jetstream.PublishOpt
	if msgID != "" {
		opts = append(opts, jetstream.WithMsgID(msgID))
	}
	return b.js.PublishMsg(ctx, msg, opts...)
}

// Info returns the current stream info.
func (b *Bus) Info(ctx context.Context) (*jetstream.StreamInfo, error) {
	return b.stream.Info(ctx)
}

// Get fetches a single stored delivery by stream sequence. Returns a
// wrapped ErrDeliveryNotFound when the sequence does not exist (or was
// discarded by retention).
func (b *Bus) Get(ctx context.Context, seq uint64) (*Envelope, error) {
	raw, err := b.stream.GetMsg(ctx, seq)
	if err != nil {
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			return nil, fmt.Errorf("sequence %d: %w", seq, ErrDeliveryNotFound)
		}
		return nil, err
	}
	return EnvelopeFromRaw(raw), nil
}

// Recent returns up to limit of the most recent deliveries, newest first,
// without payloads.
func (b *Bus) Recent(ctx context.Context, limit int) ([]*Envelope, error) {
	if limit <= 0 {
		limit = 50
	}
	info, err := b.stream.Info(ctx)
	if err != nil {
		return nil, err
	}
	st := info.State
	if st.Msgs == 0 || st.LastSeq == 0 {
		return []*Envelope{}, nil
	}
	start := uint64(1)
	if st.LastSeq > uint64(limit) {
		start = st.LastSeq - uint64(limit) + 1
	}
	if start < st.FirstSeq {
		start = st.FirstSeq
	}
	cons, err := b.stream.OrderedConsumer(ctx, jetstream.OrderedConsumerConfig{
		DeliverPolicy: jetstream.DeliverByStartSequencePolicy,
		OptStartSeq:   start,
		HeadersOnly:   true,
	})
	if err != nil {
		return nil, err
	}
	want := int(st.LastSeq - start + 1)
	out := make([]*Envelope, 0, want)
	batch, err := cons.FetchNoWait(want)
	if err != nil {
		return nil, err
	}
	for m := range batch.Messages() {
		env, err := EnvelopeFromMsg(m)
		if err != nil {
			continue
		}
		out = append(out, env)
	}
	if err := batch.Error(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}
	// Newest first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// SubscribeOptions controls a Subscribe call.
type SubscribeOptions struct {
	// Filter is a NATS subject filter under the configured prefix. Empty
	// means every delivery ("{prefix}.>").
	Filter string
	// StartSeq, when > 0, starts delivery at that stream sequence. When 0,
	// FromStart decides between all retained deliveries and new ones only.
	StartSeq uint64
	// FromStart delivers every retained message before new ones when
	// StartSeq is 0. The default (false) delivers only new deliveries.
	FromStart bool
	// Durable, when set, names a durable pull consumer whose position is
	// retained across subscriber reconnects. Messages must be acknowledged
	// via Subscription.Ack. Durable names are sanitised to a single NATS
	// token. When empty an ephemeral ordered consumer is used and Ack is a
	// no-op.
	//
	// StartSeq and FromStart only apply when the durable consumer is first
	// created: JetStream does not allow a consumer's start position to be
	// changed afterwards, and a durable's whole point is to resume from its
	// own acknowledged position regardless of what the reconnecting client
	// asks for.
	Durable string
	// AckWait overrides the durable consumer's AckWait (default
	// DefaultAckWait). Like StartSeq it only applies when the consumer is
	// first created.
	AckWait time.Duration
}

// DefaultAckWait is how long JetStream waits for a durable subscriber to
// acknowledge a delivery before redelivering it.
const DefaultAckWait = 10 * time.Second

// durablePullWait bounds each durable pull so that cancelling Next (client
// disconnect, heartbeat deadline, shutdown) takes effect within this long.
// minDurablePullWait keeps a pull near the caller's deadline valid.
const (
	durablePullWait    = time.Second
	minDurablePullWait = 10 * time.Millisecond
)

// Subscription iterates stored deliveries for one subscriber.
//
// Ephemeral (ordered) subscriptions prefetch through a MessagesContext.
// Durable subscriptions deliberately fetch one message at a time so that at
// most one unacknowledged message is ever outstanding per subscriber: a
// batch of prefetched-but-unacknowledged messages would otherwise sit
// pending for the full AckWait after a subscriber disconnects. A message
// received as the client goes away is Nak'd for immediate redelivery
// rather than left pending for AckWait (10 s); webhook volumes are low
// enough that the extra round trip per message is irrelevant.
type Subscription struct {
	msgs    jetstream.MessagesContext // ephemeral
	cons    jetstream.Consumer        // durable
	nc      *nats.Conn                // durable: carries confirmed Naks
	durable bool
}

// nakTimeout bounds the wait for the server to confirm a Nak.
const nakTimeout = 5 * time.Second

// nakBody is the JetStream negative acknowledgement (no redelivery delay).
var nakBody = []byte("-NAK")

// Next blocks until the next delivery is available or ctx is done.
func (s *Subscription) Next(ctx context.Context) (*Envelope, jetstream.Msg, error) {
	var (
		m   jetstream.Msg
		err error
	)
	if s.durable {
		for {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			// Bound the pull by a server-side expiry, not by ctx. With
			// FetchContext a message the server hands out as ctx is
			// cancelled is dropped client-side and stays pending for
			// AckWait (#336). A pull that runs to its expiry always ends
			// with the message or a server timeout, so nothing is lost.
			wait := durablePullWait
			if dl, ok := ctx.Deadline(); ok {
				if r := time.Until(dl); r < wait {
					wait = max(r, minDurablePullWait)
				}
			}
			m, err = s.cons.Next(jetstream.FetchMaxWait(wait))
			if err == nil {
				if cerr := ctx.Err(); cerr != nil {
					// The caller has gone; hand the message straight
					// back for immediate redelivery.
					_ = s.Nak(m)
					return nil, nil, cerr
				}
				break
			}
			if errors.Is(err, jetstream.ErrNoMessages) || errors.Is(err, nats.ErrTimeout) || errors.Is(err, jetstream.ErrNoHeartbeat) {
				continue
			}
			return nil, nil, err
		}
	} else {
		m, err = s.msgs.Next(jetstream.NextContext(ctx))
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return nil, nil, err
		}
	}
	env, err := EnvelopeFromMsg(m)
	if err != nil {
		return nil, nil, err
	}
	return env, m, nil
}

// Ack acknowledges a delivery on a durable subscription. For ephemeral
// subscriptions it is a no-op.
func (s *Subscription) Ack(m jetstream.Msg) error {
	if !s.durable || m == nil {
		return nil
	}
	return m.Ack()
}

// Nak returns a durable delivery to the stream for immediate redelivery.
// Call it when the message could not be handed to the subscriber (e.g. the
// client disconnected mid-write) so it does not sit pending for AckWait.
//
// The Nak is confirmed: it is sent as a request on the message's ack
// subject and Nak returns only once the server has replied, which it does
// after it has put the message on the consumer's redelivery queue.
// jetstream.Msg.Nak only publishes the Nak, and the server handles acks
// and pull requests on separate goroutines (consumer.processInboundAcks
// and processInboundNextMsgReqs), so a pull sent after a published Nak can
// be served first and get the next message ahead of the Nak'd one. A
// client-ack stream that takes over a durable must get the released
// delivery first, so its predecessor's Nak must have landed before it
// pulls.
//
// The message's own ack state is not updated, so the caller must not ack
// or Nak m again.
func (s *Subscription) Nak(m jetstream.Msg) error {
	if !s.durable || m == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), nakTimeout)
	defer cancel()
	if _, err := s.nc.RequestWithContext(ctx, m.Reply(), nakBody); err != nil {
		return fmt.Errorf("nak: %w", err)
	}
	return nil
}

// Close stops the iterator.
func (s *Subscription) Close() {
	if s.msgs != nil {
		s.msgs.Stop()
	}
}

// Subscribe creates a subscription per opts.
func (b *Bus) Subscribe(ctx context.Context, opts SubscribeOptions) (*Subscription, error) {
	filter := opts.Filter
	if filter == "" {
		filter = b.cfg.SubjectPrefix + ".>"
	}
	if !ValidFilter(b.cfg.SubjectPrefix, filter) {
		return nil, fmt.Errorf("invalid subject filter %q: must be under %q", filter, b.cfg.SubjectPrefix)
	}

	policy := jetstream.DeliverNewPolicy
	var startSeq uint64
	switch {
	case opts.StartSeq > 0:
		policy = jetstream.DeliverByStartSequencePolicy
		startSeq = opts.StartSeq
	case opts.FromStart:
		policy = jetstream.DeliverAllPolicy
	}

	var (
		cons jetstream.Consumer
		err  error
	)
	if opts.Durable != "" {
		ackWait := opts.AckWait
		if ackWait <= 0 {
			ackWait = DefaultAckWait
		}
		name := SanitizeToken(opts.Durable)
		cons, err = b.stream.Consumer(ctx, name)
		if errors.Is(err, jetstream.ErrConsumerNotFound) {
			cons, err = b.stream.CreateConsumer(ctx, jetstream.ConsumerConfig{
				Durable:        name,
				FilterSubjects: []string{filter},
				DeliverPolicy:  policy,
				OptStartSeq:    startSeq,
				AckPolicy:      jetstream.AckExplicitPolicy,
				// Subscribers ack as soon as the event is flushed to the
				// client, so a short AckWait keeps redelivery prompt when a
				// client disconnects mid-fetch without over-delivering to
				// healthy ones. Client-ack streams hold a delivery longer
				// and keep it alive with InProgress.
				AckWait:       ackWait,
				MaxAckPending: 256,
				// Durable position survives reconnects but is
				// garbage-collected after a long absence so abandoned CLIs
				// don't pin storage.
				InactiveThreshold: 7 * 24 * time.Hour,
			})
			// Two subscribers racing to create the same durable: one wins,
			// the other attaches to it.
			if errors.Is(err, jetstream.ErrConsumerExists) || errors.Is(err, jetstream.ErrConsumerNameAlreadyInUse) {
				cons, err = b.stream.Consumer(ctx, name)
			}
		}
	} else {
		cons, err = b.stream.OrderedConsumer(ctx, jetstream.OrderedConsumerConfig{
			FilterSubjects: []string{filter},
			DeliverPolicy:  policy,
			OptStartSeq:    startSeq,
		})
	}
	if err != nil {
		return nil, err
	}
	if opts.Durable != "" {
		return &Subscription{cons: cons, nc: b.nc, durable: true}, nil
	}
	msgs, err := cons.Messages(jetstream.PullMaxMessages(64))
	if err != nil {
		return nil, err
	}
	return &Subscription{msgs: msgs}, nil
}

// StartMetricsRefresh periodically copies stream size and native client
// count into the Prometheus gauges until ctx is cancelled.
func (b *Bus) StartMetricsRefresh(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	refresh := func() {
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if info, err := b.stream.Info(ictx); err == nil {
			metrics.WebhookStreamMessages.Set(float64(info.State.Msgs))
			metrics.WebhookStreamBytes.Set(float64(info.State.Bytes))
		}
		metrics.WebhookSubscribersActive.WithLabelValues("nats").Set(float64(b.NumClients()))
	}
	refresh()
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				refresh()
			}
		}
	}()
}

// Close disconnects the in-process client and shuts the server down,
// waiting for it to finish.
func (b *Bus) Close() {
	b.closeOnce.Do(func() {
		if b.nc != nil {
			b.nc.Close()
		}
		if b.srv != nil {
			b.srv.Shutdown()
			b.srv.WaitForShutdown()
		}
	})
}

// subscriberPermissions builds the permission set for native subscribers:
// everything is allowed except publishing into the delivery subject space
// (forging deliveries) and the JetStream API calls that create, alter or
// destroy streams and their messages. Consumer management, acks, inboxes
// and stream reads remain available.
func subscriberPermissions(prefix string) *natsserver.Permissions {
	return &natsserver.Permissions{
		Publish: &natsserver.SubjectPermission{
			Deny: []string{
				prefix + ".>",
				prefix,
				"$JS.API.STREAM.CREATE.>",
				"$JS.API.STREAM.UPDATE.>",
				"$JS.API.STREAM.DELETE.>",
				"$JS.API.STREAM.PURGE.>",
				"$JS.API.STREAM.RESTORE.>",
				"$JS.API.STREAM.SNAPSHOT.>",
				"$JS.API.STREAM.MSG.DELETE.>",
				"$JS.API.STREAM.PEER.REMOVE.>",
				"$JS.API.STREAM.LEADER.STEPDOWN.>",
			},
		},
	}
}

func randomPassword() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// slogNATSLogger adapts nats-server's logger interface to slog.
type slogNATSLogger struct {
	logger *slog.Logger
}

func (l *slogNATSLogger) Noticef(format string, v ...any) {
	l.logger.Info(strings.TrimSpace(fmt.Sprintf(format, v...)))
}
func (l *slogNATSLogger) Warnf(format string, v ...any) {
	l.logger.Warn(strings.TrimSpace(fmt.Sprintf(format, v...)))
}
func (l *slogNATSLogger) Fatalf(format string, v ...any) {
	l.logger.Error(strings.TrimSpace(fmt.Sprintf(format, v...)), "fatal", true)
}
func (l *slogNATSLogger) Errorf(format string, v ...any) {
	l.logger.Error(strings.TrimSpace(fmt.Sprintf(format, v...)))
}
func (l *slogNATSLogger) Debugf(format string, v ...any) {
	l.logger.Debug(strings.TrimSpace(fmt.Sprintf(format, v...)))
}
func (l *slogNATSLogger) Tracef(format string, v ...any) {
	l.logger.Debug(strings.TrimSpace(fmt.Sprintf(format, v...)), "trace", true)
}
