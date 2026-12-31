package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

const (
	portsDefaultPageSize = 20
	portsMaxPageSize     = 100
	revisionsListLimit   = 100
)

type portItem struct {
	ID             string     `json:"id"`
	HostID         string     `json:"host_id"`
	HostName       string     `json:"host_name"`
	Proto          string     `json:"proto"`
	BindAddr       string     `json:"bind_addr"`
	Port           int        `json:"port"`
	ProcessName    string     `json:"process_name"`
	PID            int        `json:"pid"`
	ContainerID    string     `json:"container_id"`
	Exposed        bool       `json:"exposed"`
	Present        bool       `json:"present"`
	Baseline       bool       `json:"baseline"`
	BaselineReason string     `json:"baseline_reason"`
	BaselineBy     string     `json:"baseline_by"`
	BaselineAt     *time.Time `json:"baseline_at"`
	FirstSeenAt    time.Time  `json:"first_seen_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	ACLMode        string     `json:"acl_mode"`
	ACLVersion     int        `json:"acl_version"`
	NeedsReapply   bool       `json:"needs_reapply"`
}

type portListQuery struct {
	HostID   string
	Filter   string
	Q        string
	Page     int
	PageSize int
}

func parsePortListQuery(r *http.Request) (portListQuery, error) {
	q := portListQuery{Filter: "all", Page: 1, PageSize: portsDefaultPageSize}
	v := r.URL.Query()
	q.HostID = strings.TrimSpace(v.Get("host_id"))
	if len(q.HostID) > 128 {
		return q, validationErrorf("host_id 过长")
	}
	filter := strings.ToLower(strings.TrimSpace(v.Get("filter")))
	switch filter {
	case "", "all":
		q.Filter = "all"
	case "nonbase", "public", "missing":
		q.Filter = filter
	default:
		return q, validationErrorf("filter 仅支持 all、nonbase、public、missing")
	}
	q.Q = strings.TrimSpace(v.Get("q"))
	if utf8.RuneCountInString(q.Q) > 128 {
		return q, validationErrorf("q 过长（最多 128 个字符）")
	}
	if raw := strings.TrimSpace(v.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100000 {
			return q, validationErrorf("page 必须为 1..100000 的整数")
		}
		q.Page = n
	}
	if raw := strings.TrimSpace(v.Get("page_size")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > portsMaxPageSize {
			return q, validationErrorf("page_size 必须为 1..%d 的整数", portsMaxPageSize)
		}
		q.PageSize = n
	}
	return q, nil
}

func escapeLikePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (svc *Service) queryPorts(ctx context.Context, hostIDs []string, filter, search string, page, pageSize int) ([]portItem, int, error) {
	items := []portItem{}
	if len(hostIDs) == 0 {
		return items, 0, nil
	}
	where := []string{"hp.host_id = ANY($1)"}
	args := []any{hostIDs}
	switch filter {
	case "nonbase":
		where = append(where, "hp.baseline = false")
	case "public":
		where = append(where, "hp.exposed = true")
	case "missing":
		where = append(where, "hp.present = false")
	}
	if search != "" {
		args = append(args, "%"+escapeLikePattern(strings.ToLower(search))+"%")
		pi := len(args)
		cond := fmt.Sprintf(`(lower(hp.process_name) LIKE $%d ESCAPE '\' OR lower(h.name) LIKE $%d ESCAPE '\' OR lower(COALESCE(h.display_name,'')) LIKE $%d ESCAPE '\' OR lower(hp.bind_addr) LIKE $%d ESCAPE '\'`, pi, pi, pi, pi)
		if n, err := strconv.Atoi(search); err == nil {
			args = append(args, n)
			cond += fmt.Sprintf(" OR hp.port = $%d", len(args))
		}
		cond += ")"
		where = append(where, cond)
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	fromSQL := ` FROM config.host_ports hp JOIN config.hosts h ON h.id = hp.host_id
		LEFT JOIN config.port_acl_policies p ON p.port_id = hp.id`

	var total int
	if err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT count(*)`+fromSQL+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limitArg := len(args) + 1
	offsetArg := len(args) + 2
	args = append(args, pageSize, (page-1)*pageSize)
	query := `SELECT hp.id, hp.host_id, h.name, hp.proto, hp.bind_addr, hp.port, hp.process_name,
		COALESCE(hp.pid,0), hp.container_id, hp.exposed, hp.present, hp.baseline, hp.baseline_reason,
		COALESCE(hp.baseline_by,''), hp.baseline_at, hp.first_seen_at, hp.last_seen_at,
		COALESCE(p.mode,'open'), COALESCE(p.version,0), COALESCE(p.needs_reapply,false)` + fromSQL + whereSQL +
		fmt.Sprintf(` ORDER BY h.name ASC, hp.host_id ASC, hp.port ASC, hp.proto ASC, hp.bind_addr ASC, hp.id ASC
		LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
	rows, err := svc.srv.Store.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var it portItem
		if err := rows.Scan(&it.ID, &it.HostID, &it.HostName, &it.Proto, &it.BindAddr, &it.Port,
			&it.ProcessName, &it.PID, &it.ContainerID, &it.Exposed, &it.Present, &it.Baseline,
			&it.BaselineReason, &it.BaselineBy, &it.BaselineAt, &it.FirstSeenAt, &it.LastSeenAt,
			&it.ACLMode, &it.ACLVersion, &it.NeedsReapply); err != nil {
			return nil, 0, err
		}
		it.FirstSeenAt = it.FirstSeenAt.UTC()
		it.LastSeenAt = it.LastSeenAt.UTC()
		if it.BaselineAt != nil {
			t := it.BaselineAt.UTC()
			it.BaselineAt = &t
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (svc *Service) loadPortItem(ctx context.Context, portID string) (portItem, error) {
	var it portItem
	err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT hp.id, hp.host_id, h.name, hp.proto, hp.bind_addr, hp.port,
		hp.process_name, COALESCE(hp.pid,0), hp.container_id, hp.exposed, hp.present, hp.baseline,
		hp.baseline_reason, COALESCE(hp.baseline_by,''), hp.baseline_at, hp.first_seen_at, hp.last_seen_at,
		COALESCE(p.mode,'open'), COALESCE(p.version,0), COALESCE(p.needs_reapply,false)
		FROM config.host_ports hp JOIN config.hosts h ON h.id = hp.host_id
		LEFT JOIN config.port_acl_policies p ON p.port_id = hp.id
		WHERE hp.id=$1`, portID).
		Scan(&it.ID, &it.HostID, &it.HostName, &it.Proto, &it.BindAddr, &it.Port, &it.ProcessName,
			&it.PID, &it.ContainerID, &it.Exposed, &it.Present, &it.Baseline, &it.BaselineReason,
			&it.BaselineBy, &it.BaselineAt, &it.FirstSeenAt, &it.LastSeenAt,
			&it.ACLMode, &it.ACLVersion, &it.NeedsReapply)
	if errors.Is(err, pgx.ErrNoRows) {
		return it, notFoundErrorf("端口不存在")
	}
	if err != nil {
		return it, err
	}
	it.FirstSeenAt = it.FirstSeenAt.UTC()
	it.LastSeenAt = it.LastSeenAt.UTC()
	if it.BaselineAt != nil {
		t := it.BaselineAt.UTC()
		it.BaselineAt = &t
	}
	return it, nil
}

func (svc *Service) handleListPorts(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	q, err := parsePortListQuery(r)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口查询失败")
		return
	}
	hosts, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口查询失败")
		return
	}
	hostIDs := make([]string, 0, len(hosts))
	if q.HostID != "" {
		if _, ok := hostByID[q.HostID]; !ok {
			writeNetError(w, r, svc.log, notFoundErrorf("主机不存在或不在当前账号范围内"), "主机不存在")
			return
		}
		hostIDs = append(hostIDs, q.HostID)
	} else {
		for _, h := range hosts {
			hostIDs = append(hostIDs, h.ID)
		}
	}
	items, total, err := svc.queryPorts(r.Context(), hostIDs, q.Filter, q.Q, q.Page, q.PageSize)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": q.Page, "page_size": q.PageSize})
}

func (svc *Service) handleHostPorts(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	hostID := chi.URLParam(r, "id")
	q, err := parsePortListQuery(r)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口查询失败")
		return
	}
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口查询失败")
		return
	}
	if _, ok := hostByID[hostID]; !ok {
		writeNetError(w, r, svc.log, notFoundErrorf("主机不存在或不在当前账号范围内"), "主机不存在")
		return
	}
	items, total, err := svc.queryPorts(r.Context(), []string{hostID}, q.Filter, q.Q, q.Page, q.PageSize)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": q.Page, "page_size": q.PageSize})
}

func (svc *Service) handleSetPortBaseline(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	hostID := chi.URLParam(r, "id")
	portID := chi.URLParam(r, "port_id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		writeNetError(w, r, svc.log, validationErrorf("请求格式错误"), "请求格式错误")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(reason); n < 2 {
		writeNetError(w, r, svc.log, validationErrorf("reason 必填且至少 2 个字符"), "reason 必填且至少 2 个字符")
		return
	}
	if utf8.RuneCountInString(reason) > 500 {
		writeNetError(w, r, svc.log, validationErrorf("reason 过长（最多 500 个字符）"), "reason 过长")
		return
	}
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口基线设置失败")
		return
	}
	if _, ok := hostByID[hostID]; !ok {
		writeNetError(w, r, svc.log, notFoundErrorf("主机不存在或不在当前账号范围内"), "主机不存在")
		return
	}

	type portMeta struct {
		ID, HostID, Proto, BindAddr, ProcessName string
		Port, PID                                int
		Present, Baseline                        bool
	}
	var meta portMeta
	err = svc.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `SELECT id, host_id, proto, bind_addr, port, process_name, COALESCE(pid,0), present, baseline
			FROM config.host_ports WHERE id=$1 FOR UPDATE`, portID).
			Scan(&meta.ID, &meta.HostID, &meta.Proto, &meta.BindAddr, &meta.Port, &meta.ProcessName, &meta.PID, &meta.Present, &meta.Baseline)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundErrorf("端口不存在")
		}
		if err != nil {
			return err
		}
		if meta.HostID != hostID {
			return conflictErrorf("port_host_mismatch", "端口不属于该主机")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE config.host_ports
			SET baseline=true, baseline_reason=$2, baseline_by=$3, baseline_at=now() WHERE id=$1`,
			portID, reason, p.UserID); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{
			"port_id": portID, "host_id": hostID, "proto": meta.Proto, "bind_addr": meta.BindAddr,
			"port": meta.Port, "process_name": meta.ProcessName, "pid": meta.PID,
			"reason": reason, "previous_baseline": meta.Baseline,
		})
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.port_baseline_events
			(id, host_id, proto, port, event_type, detail_json, actor)
			VALUES ($1,$2,$3,$4,'baseline_set',$5::jsonb,$6)`,
			ids.New("pbe"), hostID, meta.Proto, meta.Port, string(detail), p.UserID); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "PORT_BASELINE_SET", "port", portID, hostID)
		ev.Params = map[string]any{
			"port_id": portID, "host_id": hostID, "proto": meta.Proto, "bind_addr": meta.BindAddr,
			"port": meta.Port, "process_name": meta.ProcessName, "pid": meta.PID,
			"reason": reason, "previous_baseline": meta.Baseline,
		}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口基线设置失败")
		return
	}
	item, itemErr := svc.loadPortItem(r.Context(), portID)
	if itemErr != nil {
		api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": portID, "host_id": hostID})
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": portID, "port": item})
}

func scanACLGroupTxRow(row pgx.Row) (aclGroupRow, error) {
	var g aclGroupRow
	var cidrsRaw, hostsRaw []byte
	err := row.Scan(&g.ID, &g.Name, &g.Kind, &cidrsRaw, &hostsRaw, &g.HostGroupID, &g.Builtin, &g.CreatedAt, &g.CreatedBy)
	if err != nil {
		return g, err
	}
	g.CIDRs = decodeJSONStringSlice(cidrsRaw)
	g.HostIDs = decodeJSONStringSlice(hostsRaw)
	g.CreatedAt = g.CreatedAt.UTC()
	return g, nil
}

const aclGroupSelectCols = `id, name, kind, cidrs_json, host_ids_json, COALESCE(host_group_id,''), builtin, created_at, COALESCE(created_by,'')`

func (svc *Service) loadACLGroupView(ctx context.Context, groupID string, visible map[string]bool) (ACLGroupView, error) {
	g, err := scanACLGroupTxRow(svc.srv.Store.Pool.QueryRow(ctx, `SELECT `+aclGroupSelectCols+` FROM config.acl_groups WHERE id=$1`, groupID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ACLGroupView{}, notFoundErrorf("名单组不存在")
	}
	if err != nil {
		return ACLGroupView{}, err
	}
	return aclGroupView(ctx, svc.srv.Store.Pool, g, visible)
}

func (svc *Service) handleListACLGroups(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	visible, err := svc.scopeHostSet(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组查询失败")
		return
	}
	rows, err := svc.srv.Store.Pool.Query(r.Context(), `SELECT `+aclGroupSelectCols+` FROM config.acl_groups ORDER BY builtin DESC, name ASC, id ASC`)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组查询失败")
		return
	}
	groups := make([]aclGroupRow, 0)
	for rows.Next() {
		g, err := scanACLGroupTxRow(rows)
		if err != nil {
			rows.Close()
			writeNetError(w, r, svc.log, err, "名单组查询失败")
			return
		}
		groups = append(groups, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeNetError(w, r, svc.log, err, "名单组查询失败")
		return
	}
	items := make([]ACLGroupView, 0, len(groups))
	for _, g := range groups {
		v, err := aclGroupView(r.Context(), svc.srv.Store.Pool, g, visible)
		if err != nil {
			writeNetError(w, r, svc.log, err, "名单组查询失败")
			return
		}
		items = append(items, v)
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func isUniqueViolationErr(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

type aclGroupWriteReq struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	CIDRs   []string `json:"cidrs"`
	HostIDs []string `json:"host_ids"`
}

func (svc *Service) handleCreateACLGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req aclGroupWriteReq
	if err := api.DecodeJSON(r, &req); err != nil {
		writeNetError(w, r, svc.log, validationErrorf("请求格式错误"), "请求格式错误")
		return
	}
	name, err := validateACLGroupName(req.Name)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组校验失败")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if !aclValidKinds[kind] {
		writeNetError(w, r, svc.log, validationErrorf("kind 仅支持 ip 或 host"), "kind 非法")
		return
	}
	cidrs := []string{}
	hostIDs := []string{}
	switch kind {
	case "ip":
		if len(req.HostIDs) > 0 {
			writeNetError(w, r, svc.log, validationErrorf("kind=ip 的名单组不能提供 host_ids"), "参数非法")
			return
		}
		cidrs, err = normalizeCIDRListStrict(req.CIDRs, aclMaxIPGroupCIDRs, "cidrs")
		if err != nil {
			writeNetError(w, r, svc.log, err, "CIDR 校验失败")
			return
		}
	case "host":
		if len(req.CIDRs) > 0 {
			writeNetError(w, r, svc.log, validationErrorf("kind=host 的名单组不能提供 cidrs"), "参数非法")
			return
		}
		hostIDs, err = validateHostIDList(r.Context(), svc.srv.Store.Pool, req.HostIDs)
		if err != nil {
			writeNetError(w, r, svc.log, err, "主机列表校验失败")
			return
		}
	}
	groupID := ids.New("acl")
	cidrsJSON, _ := json.Marshal(cidrs)
	hostsJSON, _ := json.Marshal(hostIDs)
	err = svc.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM config.acl_groups WHERE name=$1)`, name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return conflictErrorf("conflict", "名单组名称已存在")
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.acl_groups
			(id, name, kind, cidrs_json, host_ids_json, builtin, created_by)
			VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,false,$6)`,
			groupID, name, kind, string(cidrsJSON), string(hostsJSON), p.UserID); err != nil {
			if isUniqueViolationErr(err) {
				return conflictErrorf("conflict", "名单组名称已存在")
			}
			return err
		}
		ev := audit.FromPrincipal(p, "ACL_GROUP_CREATE", "acl_group", groupID, "")
		ev.Params = map[string]any{"id": groupID, "name": name, "kind": kind, "cidrs": cidrs, "host_ids": hostIDs}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组创建失败")
		return
	}
	visible, err := svc.scopeHostSet(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组创建失败")
		return
	}
	view, err := svc.loadACLGroupView(r.Context(), groupID, visible)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组创建失败")
		return
	}
	api.WriteJSON(w, http.StatusCreated, view)
}

type aclGroupPatchReq struct {
	Name    *string   `json:"name"`
	CIDRs   *[]string `json:"cidrs"`
	HostIDs *[]string `json:"host_ids"`
}

func (svc *Service) handlePatchACLGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	groupID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req aclGroupPatchReq
	if err := api.DecodeJSON(r, &req); err != nil {
		writeNetError(w, r, svc.log, validationErrorf("请求格式错误"), "请求格式错误")
		return
	}
	if req.Name == nil && req.CIDRs == nil && req.HostIDs == nil {
		writeNetError(w, r, svc.log, validationErrorf("没有需要更新的字段"), "没有需要更新的字段")
		return
	}
	err := svc.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		g, err := scanACLGroupTxRow(tx.QueryRow(r.Context(), `SELECT `+aclGroupSelectCols+` FROM config.acl_groups WHERE id=$1 FOR UPDATE`, groupID))
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundErrorf("名单组不存在")
		}
		if err != nil {
			return err
		}
		if g.Builtin {
			return newRequestError(http.StatusForbidden, "builtin_group", "内置名单组不可修改")
		}
		setClauses := []string{}
		args := []any{groupID}
		changedFields := []string{}
		finalName := g.Name
		finalCIDRs := append([]string{}, g.CIDRs...)
		finalHostIDs := append([]string{}, g.HostIDs...)
		changedMembers := false

		if req.Name != nil {
			name, nerr := validateACLGroupName(*req.Name)
			if nerr != nil {
				return nerr
			}
			if name != g.Name {
				var dup bool
				if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM config.acl_groups WHERE name=$1 AND id<>$2)`, name, groupID).Scan(&dup); err != nil {
					return err
				}
				if dup {
					return conflictErrorf("conflict", "名单组名称已存在")
				}
				args = append(args, name)
				setClauses = append(setClauses, fmt.Sprintf("name=$%d", len(args)))
				finalName = name
				changedFields = append(changedFields, "name")
			}
		}
		switch g.Kind {
		case "ip":
			if req.HostIDs != nil && len(*req.HostIDs) > 0 {
				return validationErrorf("kind=ip 的名单组只能更新 cidrs")
			}
			if req.CIDRs != nil {
				cidrs, cerr := normalizeCIDRListStrict(*req.CIDRs, aclMaxIPGroupCIDRs, "cidrs")
				if cerr != nil {
					return cerr
				}
				raw, _ := json.Marshal(cidrs)
				args = append(args, string(raw))
				setClauses = append(setClauses, fmt.Sprintf("cidrs_json=$%d::jsonb", len(args)))
				finalCIDRs = cidrs
				changedFields = append(changedFields, "cidrs")
				changedMembers = true
			}
		case "host":
			if req.CIDRs != nil && len(*req.CIDRs) > 0 {
				return validationErrorf("kind=host 的名单组只能更新 host_ids")
			}
			if req.HostIDs != nil {
				hostIDs, herr := validateHostIDList(r.Context(), tx, *req.HostIDs)
				if herr != nil {
					return herr
				}
				raw, _ := json.Marshal(hostIDs)
				args = append(args, string(raw))
				setClauses = append(setClauses, fmt.Sprintf("host_ids_json=$%d::jsonb", len(args)))
				finalHostIDs = hostIDs
				changedFields = append(changedFields, "host_ids")
				changedMembers = true
			}
		default:
			return validationErrorf("名单组类型不受支持")
		}
		if len(setClauses) > 0 {
			if _, err := tx.Exec(r.Context(), `UPDATE config.acl_groups SET `+strings.Join(setClauses, ", ")+` WHERE id=$1`, args...); err != nil {
				if isUniqueViolationErr(err) {
					return conflictErrorf("conflict", "名单组名称已存在")
				}
				return err
			}
		}
		var marked int64
		if changedMembers {
			ct, err := tx.Exec(r.Context(), `UPDATE config.port_acl_policies SET needs_reapply=true, updated_at=now()
				WHERE allow_group_ids_json @> jsonb_build_array($1::text)
				   OR deny_group_ids_json @> jsonb_build_array($1::text)`, groupID)
			if err != nil {
				return err
			}
			marked = ct.RowsAffected()
		}
		ev := audit.FromPrincipal(p, "ACL_GROUP_UPDATED", "acl_group", groupID, "")
		ev.Params = map[string]any{
			"id": groupID, "name": finalName, "kind": g.Kind,
			"cidrs": finalCIDRs, "host_ids": finalHostIDs,
			"changed_fields": changedFields, "needs_reapply_policies": marked,
		}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组更新失败")
		return
	}
	visible, err := svc.scopeHostSet(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组更新失败")
		return
	}
	view, err := svc.loadACLGroupView(r.Context(), groupID, visible)
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组更新失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

func (svc *Service) handleDeleteACLGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	groupID := strings.TrimSpace(chi.URLParam(r, "id"))
	err := svc.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		var id, name, kind string
		var builtin bool
		err := tx.QueryRow(r.Context(), `SELECT id, name, kind, builtin FROM config.acl_groups WHERE id=$1 FOR UPDATE`, groupID).
			Scan(&id, &name, &kind, &builtin)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundErrorf("名单组不存在")
		}
		if err != nil {
			return err
		}
		if builtin {
			return newRequestError(http.StatusForbidden, "builtin_group", "内置名单组不可删除")
		}
		policyRows, err := tx.Query(r.Context(), `SELECT allow_group_ids_json, deny_group_ids_json FROM config.port_acl_policies`)
		if err != nil {
			return err
		}
		refs := make([]aclPolicyRefs, 0)
		for policyRows.Next() {
			var allowRaw, denyRaw []byte
			if err := policyRows.Scan(&allowRaw, &denyRaw); err != nil {
				policyRows.Close()
				return err
			}
			refs = append(refs, aclPolicyRefs{
				AllowGroupIDs: decodeJSONStringSlice(allowRaw),
				DenyGroupIDs:  decodeJSONStringSlice(denyRaw),
			})
		}
		policyRows.Close()
		if err := policyRows.Err(); err != nil {
			return err
		}
		if aclGroupInUse(groupID, refs) {
			return conflictErrorf("acl_group_in_use", "名单组正被端口访问策略引用，无法删除")
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM config.acl_groups WHERE id=$1`, groupID); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "ACL_GROUP_DELETE", "acl_group", groupID, "")
		ev.Params = map[string]any{"id": groupID, "name": name, "kind": kind}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeNetError(w, r, svc.log, err, "名单组删除失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": groupID})
}

func (svc *Service) handleGetPortACL(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	portID := strings.TrimSpace(chi.URLParam(r, "port_id"))
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略查询失败")
		return
	}
	port, err := loadACLPortRow(r.Context(), svc.srv.Store.Pool, portID)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略查询失败")
		return
	}
	if _, ok := hostByID[port.HostID]; !ok {
		writeNetError(w, r, svc.log, notFoundErrorf("端口不存在或不在当前账号范围内"), "端口不存在")
		return
	}
	visible, err := svc.scopeHostSet(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略查询失败")
		return
	}
	pol, err := loadACLPolicyRow(r.Context(), svc.srv.Store.Pool, portID)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略查询失败")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(pol.Mode))
	if !aclValidModes[mode] {
		mode = "open"
	}

	groupIDs := cleanACLGroupIDs(append(append([]string{}, pol.AllowGroupIDs...), pol.DenyGroupIDs...))
	groups := make([]ACLGroupView, 0, len(groupIDs))
	if len(groupIDs) > 0 {
		groupRows, gerr := loadACLGroups(r.Context(), svc.srv.Store.Pool, groupIDs)
		if gerr != nil {
			writeNetError(w, r, svc.log, gerr, "端口策略查询失败")
			return
		}
		for _, gid := range groupIDs {
			if g, ok := groupRows[gid]; ok {
				v, verr := aclGroupView(r.Context(), svc.srv.Store.Pool, g, visible)
				if verr != nil {
					writeNetError(w, r, svc.log, verr, "端口策略查询失败")
					return
				}
				groups = append(groups, v)
			}
		}
	}
	resp := map[string]any{
		"port_id": port.ID, "host_id": port.HostID, "proto": normalizeProto(port.Proto), "port": port.Port,
		"bind_addr": port.BindAddr, "process_name": port.ProcessName,
		"mode": mode, "allow_group_ids": pol.AllowGroupIDs, "deny_group_ids": pol.DenyGroupIDs,
		"version": pol.Version, "needs_reapply": pol.NeedsReapply, "reason": pol.Reason,
		"updated_by": pol.UpdatedBy, "updated_at": pol.UpdatedAt, "groups": groups,
	}
	if intent, rerr := ResolveACLPolicy(r.Context(), svc.srv.Store, portID); rerr == nil {
		summary, diff, rules := BuildRuleSummary(port.HostID, port.Proto, port.Port, intent)
		resp["effective"] = map[string]any{
			"table": ACLTableRef, "allow_group_ids": intent.AllowGroupIDs, "deny_group_ids": intent.DenyGroupIDs,
			"allow_cidrs": intent.AllowCIDRs, "deny_cidrs": intent.DenyCIDRs,
			"rules": rules, "summary": summary, "diff": diff,
		}
	} else {
		resp["effective"] = map[string]any{"error": rerr.Error()}
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (svc *Service) handleListPortACLRevisions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	portID := strings.TrimSpace(chi.URLParam(r, "port_id"))
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略版本查询失败")
		return
	}
	port, err := loadACLPortRow(r.Context(), svc.srv.Store.Pool, portID)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略版本查询失败")
		return
	}
	if _, ok := hostByID[port.HostID]; !ok {
		writeNetError(w, r, svc.log, notFoundErrorf("端口不存在或不在当前账号范围内"), "端口不存在")
		return
	}
	rows, err := svc.srv.Store.Pool.Query(r.Context(), `SELECT id, port_id, version, policy_json,
		COALESCE(job_id,''), result, created_at, COALESCE(actor,'')
		FROM config.port_acl_revisions WHERE port_id=$1
		ORDER BY created_at DESC, version DESC, id DESC LIMIT $2`, portID, revisionsListLimit)
	if err != nil {
		writeNetError(w, r, svc.log, err, "端口策略版本查询失败")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, pid, jobID, result, actor string
		var version int
		var policyRaw []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &pid, &version, &policyRaw, &jobID, &result, &createdAt, &actor); err != nil {
			writeNetError(w, r, svc.log, err, "端口策略版本查询失败")
			return
		}
		if len(policyRaw) == 0 {
			policyRaw = []byte("{}")
		}
		items = append(items, map[string]any{
			"id": id, "port_id": pid, "version": version, "policy_json": json.RawMessage(policyRaw),
			"job_id": jobID, "result": result, "created_at": createdAt.UTC(), "actor": actor,
		})
	}
	if err := rows.Err(); err != nil {
		writeNetError(w, r, svc.log, err, "端口策略版本查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
