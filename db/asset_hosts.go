package db

import "strings"

// assetURLHost extracts the host of a URL asset in SQL: scheme, optional
// userinfo, then the host up to a port, path, query or fragment.
const assetURLHost = `lower(substring(url from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/]*@)?([^/:?#\[\]]+)'))`

// AssetHostKnown reports whether host is one of the recorded assets: the
// domain of a domain asset, a domain bound to an IP asset, the address of an
// IP asset, or the host of a URL asset. The target gate, the recording proxy
// and the agent egress firewall let an asset through without a pin.
func (d *DB) AssetHostKnown(host string) (bool, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false, nil
	}
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM assets WHERE
    lower(domain) = $1
 OR ip = $1
 OR EXISTS (SELECT 1 FROM unnest(bound_domains) b WHERE lower(b) = $1)
 OR (url IS NOT NULL AND `+assetURLHost+` = $1))`, host).Scan(&ok)
	return ok, err
}

// ListAssetHosts returns every distinct asset host: names (domains, bound
// domains, URL hosts) and IP addresses, for the egress firewall allowlist.
func (d *DB) ListAssetHosts() (names, ips []string, err error) {
	rows, err := d.Query(`SELECT DISTINCT h FROM (
  SELECT lower(domain) AS h FROM assets WHERE domain IS NOT NULL AND domain <> ''
  UNION SELECT lower(b) FROM assets, unnest(bound_domains) b
  UNION SELECT ` + assetURLHost + ` FROM assets WHERE url IS NOT NULL AND url <> ''
  UNION SELECT ip FROM assets WHERE ip IS NOT NULL AND ip <> ''
) s WHERE h IS NOT NULL AND h <> ''`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, nil, err
		}
		if isIPLiteral(h) {
			ips = append(ips, h)
		} else {
			names = append(names, h)
		}
	}
	return names, ips, rows.Err()
}

// ActiveTargetPinsAnyScope returns the active pins of host on port (or port 0)
// of every task and conversation: an approval covers every session until it
// is revoked. The pins of scope come first, so an approval of new addresses
// extends the session's own pin.
func (d *DB) ActiveTargetPinsAnyScope(scope TargetScopeRef, host string, port int) ([]*TargetPin, error) {
	return queryTargetPins(d, `SELECT `+targetPinCols+` FROM target_pins
WHERE host=$3 AND port IN ($4, 0) AND status='active'
ORDER BY (`+targetPinScope+`) DESC, port DESC, id DESC`, scope.TaskID, scope.ConversationID, host, port)
}
