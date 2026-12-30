package xray

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"nori/internal/models"
)

const (
	statsQueryMethod      = "/xray.app.stats.command.StatsService/QueryStats"
	xrayUsersStatsMethod  = "/xray.app.stats.command.StatsService/GetUsersStats"
	v2rayStatsQueryMethod = "/v2ray.core.app.stats.command.StatsService/QueryStats"
	alterInboundMethod    = "/xray.app.proxyman.command.HandlerService/AlterInbound"
)

type OnlineIP struct {
	IP       string `json:"ip"`
	LastSeen int64  `json:"last_seen"`
}

// UserOnlineIPs returns online source IPs per user (from StatsService.GetUsersStats, include_traffic=false).
func (c *Client) UserOnlineIPs(ctx context.Context) (map[int64][]OnlineIP, error) {
	var req []byte
	req = pbAppendBool(req, 1, false)
	resp, err := c.invoke(ctx, xrayUsersStatsMethod, req)
	if err != nil {
		return nil, err
	}
	return parseUserStats(resp)
}

func parseUserStats(data []byte) (map[int64][]OnlineIP, error) {
	out := map[int64][]OnlineIP{}
	fields, err := pbParse(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		if f.num != 1 || f.wire != wireBytes {
			continue
		}
		uf, err := pbParse(f.bytes)
		if err != nil {
			return nil, err
		}
		var email string
		var ips []OnlineIP
		for _, x := range uf {
			switch {
			case x.num == 1 && x.wire == wireBytes:
				email = string(x.bytes)
			case x.num == 2 && x.wire == wireBytes:
				ipf, err := pbParse(x.bytes)
				if err != nil {
					return nil, err
				}
				var ip OnlineIP
				for _, y := range ipf {
					if y.num == 1 && y.wire == wireBytes {
						ip.IP = string(y.bytes)
					}
					if y.num == 2 && y.wire == wireVarint {
						ip.LastSeen = int64(y.varint)
					}
				}
				if ip.IP != "" {
					ips = append(ips, ip)
				}
			}
		}
		if id, ok := UserIDFromEmail(email); ok {
			out[id] = ips
		}
	}
	return out, nil
}

// rawCodec passes pre-encoded protobuf bytes through gRPC.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec: expected []byte, got %T", v)
	}
	return b, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: expected *[]byte, got %T", v)
	}
	*p = append((*p)[:0], data...)
	return nil
}

// Name returns "proto" so the gRPC content-subtype stays compatible with the Xray server.
func (rawCodec) Name() string { return "proto" }

type Client struct {
	addr        string
	conn        *grpc.ClientConn
	statsMethod string
}

func NewClient(addr string) (*Client, error) {
	if addr == "" {
		addr = DefaultStatsListen
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	return &Client{addr: addr, conn: conn, statsMethod: statsQueryMethod}, nil
}

// NewV2RayClient connects to a V2Ray-compatible stats API (used by sing-box's v2ray_api).
func NewV2RayClient(addr string) (*Client, error) {
	c, err := NewClient(addr)
	if err != nil {
		return nil, err
	}
	c.statsMethod = v2rayStatsQueryMethod
	return c, nil
}

func (c *Client) Close() error {
	return c.conn.Close()
}

func (c *Client) invoke(ctx context.Context, method string, req []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var resp []byte
	if err := c.conn.Invoke(ctx, method, req, &resp, grpc.ForceCodec(rawCodec{})); err != nil {
		return nil, err
	}
	return resp, nil
}

type Stat struct {
	Name  string
	Value int64
}

// QueryStats fetches Xray counters matching pattern (empty = all).
func (c *Client) QueryStats(ctx context.Context, pattern string, reset bool) ([]Stat, error) {
	var req []byte
	req = pbAppendString(req, 1, pattern)
	req = pbAppendBool(req, 2, reset)
	method := c.statsMethod
	if method == "" {
		method = statsQueryMethod
	}
	resp, err := c.invoke(ctx, method, req)
	if err != nil {
		return nil, err
	}
	fields, err := pbParse(resp)
	if err != nil {
		return nil, err
	}
	var out []Stat
	for _, f := range fields {
		if f.num != 1 || f.wire != wireBytes {
			continue
		}
		st, err := parseStat(f.bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

func parseStat(data []byte) (Stat, error) {
	var st Stat
	fields, err := pbParse(data)
	if err != nil {
		return st, err
	}
	for _, f := range fields {
		switch {
		case f.num == 1 && f.wire == wireBytes:
			st.Name = string(f.bytes)
		case f.num == 2 && f.wire == wireVarint:
			st.Value = int64(f.varint)
		}
	}
	return st, nil
}

func (c *Client) alterInbound(ctx context.Context, tag, opType string, opValue []byte) error {
	var typed []byte
	typed = pbAppendString(typed, 1, opType)
	typed = pbAppendBytes(typed, 2, opValue)
	var req []byte
	req = pbAppendString(req, 1, tag)
	req = pbAppendMessage(req, 2, typed)
	_, err := c.invoke(ctx, alterInboundMethod, req)
	return err
}

func encodeRemoveUserOp(email string) []byte {
	return pbAppendString(nil, 1, email)
}

// RemoveUser disconnects a user from one inbound without restarting Xray.
func (c *Client) RemoveUser(ctx context.Context, inboundTag, email string) error {
	return c.alterInbound(ctx, inboundTag, "xray.app.proxyman.command.RemoveUserOperation", encodeRemoveUserOp(email))
}

func accountFor(protocol string, cfg InboundConfig, u models.User) (string, []byte, error) {
	switch protocol {
	case ProtocolVLESSReality, ProtocolVLESSXHTTPReality, ProtocolVLESSWSTLS:
		flow := ""
		if protocol == ProtocolVLESSReality {
			flow = cfg.Flow
			if flow == "" {
				flow = DefaultFlow
			}
		}
		var acc []byte
		acc = pbAppendString(acc, 1, u.UUID)
		acc = pbAppendString(acc, 2, flow)
		return "xray.proxy.vless.Account", acc, nil
	case ProtocolTrojanGRPCTLS:
		if u.Password == "" {
			return "", nil, fmt.Errorf("user %d has no password", u.ID)
		}
		var acc []byte
		acc = pbAppendString(acc, 1, u.Password)
		return "xray.proxy.trojan.Account", acc, nil
	case ProtocolVMessWSTLS:
		if u.UUID == "" {
			return "", nil, fmt.Errorf("user %d has no uuid", u.ID)
		}
		var acc []byte
		acc = pbAppendString(acc, 1, u.UUID)
		return "xray.proxy.vmess.Account", acc, nil
	case ProtocolShadowsocks2022:
		key, err := UserSSKey(u.SSKey, cfg.Method)
		if err != nil {
			return "", nil, err
		}
		var acc []byte
		acc = pbAppendString(acc, 1, key)
		return "xray.proxy.shadowsocks_2022.Account", acc, nil
	default:
		return "", nil, fmt.Errorf("unsupported protocol %q", protocol)
	}
}

// encodeAddUserOp builds AlterInboundRequest.operation (= AddUserOperation) for a user and inbound.
func encodeAddUserOp(ib models.Inbound, u models.User) ([]byte, error) {
	cfg, err := DecodeInboundConfig(ib.Config)
	if err != nil {
		return nil, err
	}
	accType, accVal, err := accountFor(ib.Protocol, cfg, u)
	if err != nil {
		return nil, err
	}
	var account []byte
	account = pbAppendString(account, 1, accType)
	account = pbAppendBytes(account, 2, accVal)
	var user []byte
	user = pbAppendString(user, 2, Email(u))
	user = pbAppendMessage(user, 3, account)
	return pbAppendMessage(nil, 1, user), nil
}

// AddUser adds a user to one inbound at runtime without restarting Xray.
func (c *Client) AddUser(ctx context.Context, ib models.Inbound, u models.User) error {
	op, err := encodeAddUserOp(ib, u)
	if err != nil {
		return err
	}
	return c.alterInbound(ctx, InboundTag(ib.ID), "xray.app.proxyman.command.AddUserOperation", op)
}
