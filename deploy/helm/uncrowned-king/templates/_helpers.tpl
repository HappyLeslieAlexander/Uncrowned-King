{{/*
Expand the name of the chart.
*/}}
{{- define "uncrowned-king.name" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.global "where" "global") -}}
{{- $nameOverride := "" -}}
{{- if and (kindIs "map" .Values.global) (hasKey .Values.global "nameOverride") (not (kindIs "invalid" .Values.global.nameOverride)) -}}
{{- if not (kindIs "string" .Values.global.nameOverride) -}}
{{- fail (printf "global.nameOverride must be a string (got %s)" (kindOf .Values.global.nameOverride)) -}}
{{- end -}}
{{- if ne .Values.global.nameOverride "" -}}
{{- include "uncrowned-king.validate_dns_label" (dict "value" .Values.global.nameOverride "where" "global.nameOverride") -}}
{{- $nameOverride = .Values.global.nameOverride -}}
{{- end -}}
{{- end -}}
{{- $result := regexReplaceAll "-+$" (default .Chart.Name $nameOverride | trunc 63) "" -}}
{{- if empty $result -}}
{{- fail "rendered uncrowned-king.name must not be empty" -}}
{{- end -}}
{{- $result }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "uncrowned-king.fullname" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.global "where" "global") -}}
{{- $fullnameOverride := "" -}}
{{- if and (kindIs "map" .Values.global) (hasKey .Values.global "fullnameOverride") (not (kindIs "invalid" .Values.global.fullnameOverride)) -}}
{{- if not (kindIs "string" .Values.global.fullnameOverride) -}}
{{- fail (printf "global.fullnameOverride must be a string (got %s)" (kindOf .Values.global.fullnameOverride)) -}}
{{- end -}}
{{- if ne .Values.global.fullnameOverride "" -}}
{{- include "uncrowned-king.validate_dns1035_label" (dict "value" .Values.global.fullnameOverride "where" "global.fullnameOverride") -}}
{{- $fullnameOverride = .Values.global.fullnameOverride -}}
{{- end -}}
{{- end -}}
{{- $result := "" -}}
{{- if $fullnameOverride }}
{{- $result = regexReplaceAll "[^a-z0-9]+$" ($fullnameOverride | trunc 44) "" }}
{{- else }}
{{- $name := include "uncrowned-king.name" . }}
{{- $rel := regexReplaceAll "[^a-z0-9-]+" (lower .Release.Name) "-" | trimAll "-" }}
{{- $base := "" }}
{{- if empty $rel }}
{{- $base = $name }}
{{- else if contains $name $rel }}
{{- $base = $rel }}
{{- else }}
{{- $base = printf "%s-%s" $rel $name }}
{{- end }}
{{- if not (mustRegexMatch "^[a-z]" $base) }}
{{- $base = printf "uk-%s" $base }}
{{- end }}
{{- $result = regexReplaceAll "[^a-z0-9]+$" ($base | trunc 44) "" }}
{{- end }}
{{- if or (empty $result) (not (mustRegexMatch "^[a-z]([a-z0-9-]*[a-z0-9])?$" $result)) -}}
{{- fail (printf "rendered uncrowned-king.fullname %q must be a valid RFC 1035 DNS label" $result) -}}
{{- end -}}
{{- $result }}
{{- end }}

{{/*
Server fullname
*/}}
{{- define "uncrowned-king.server.fullname" -}}
{{- regexReplaceAll "[^a-z0-9]+$" (printf "%s-server" (include "uncrowned-king.fullname" .) | trunc 63) "" }}
{{- end }}

{{/*
Client fullname
*/}}
{{- define "uncrowned-king.client.fullname" -}}
{{- regexReplaceAll "[^a-z0-9]+$" (printf "%s-client" (include "uncrowned-king.fullname" .) | trunc 63) "" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "uncrowned-king.labels" -}}
helm.sh/chart: {{ regexReplaceAll "-+$" (printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63) "" | quote }}
app.kubernetes.io/name: {{ include "uncrowned-king.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end }}

{{/*
Server selector labels
*/}}
{{- define "uncrowned-king.server.selectorLabels" -}}
app.kubernetes.io/name: {{ include "uncrowned-king.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: server
{{- end }}

{{/*
Client selector labels
*/}}
{{- define "uncrowned-king.client.selectorLabels" -}}
app.kubernetes.io/name: {{ include "uncrowned-king.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: client
{{- end }}

{{/*
Validates one credential secret and fails closed at render time. Call with a
dict holding `secret` and `where` (the values path named in the error).

Rejects: empty/whitespace-only values, anything under 32 characters after
trimming, placeholder text (case-insensitive, trimmed), and any character
outside [A-Za-z0-9+/=._~-]. The charset bound is what keeps the value safe to
interpolate into the rendered credentials.toml: quotes, backslashes,
newlines and other TOML-breaking or log-forging characters can never reach
it, so a bad value fails `helm template` instead of CrashLooping the pod on
a config parse error.
*/}}
{{- define "uncrowned-king.validate_credential_secret" -}}
{{- $secret := toString .secret -}}
{{- $trimmed := trim $secret -}}
{{- $where := .where -}}
{{- $lower := lower $trimmed -}}
{{- if or (not $trimmed) (lt (len $trimmed) 32) (hasPrefix "replace-with" $lower) (hasPrefix "replace_me" $lower) (hasPrefix "replace-me" $lower) (hasPrefix "changeme" $lower) (hasPrefix "placeholder" $lower) (hasPrefix "dummy" $lower) (hasPrefix "example" $lower) }}
{{- fail (printf "Security error: placeholder or empty credential secret found in %s. You must configure a secure secret of at least 32 characters (64-character hex recommended) before deployment." $where) }}
{{- end }}
{{- if ne $secret $trimmed }}
{{- fail (printf "Security error: credential secret in %s must not be surrounded by whitespace." $where) }}
{{- end }}
{{- if not (mustRegexMatch "^[A-Za-z0-9+/=._~-]+$" $trimmed) }}
{{- fail (printf "Security error: credential secret in %s contains characters outside [A-Za-z0-9+/=._~-]. Quotes, backslashes, whitespace and control characters would break the rendered TOML configuration." $where) }}
{{- end }}
{{- end }}

{{/*
Validates a credential key id for the same TOML-safety reason as
`uncrowned-king.validate_credential_secret`; key ids are shorter and not
secret, but they are interpolated into the same quoted TOML string.
*/}}
{{- define "uncrowned-king.validate_credential_key_id" -}}
{{- $where := .where -}}
{{- if not (kindIs "string" .key_id) -}}
{{- fail (printf "Security error: key_id in %s must be a string (got %s) containing only [A-Za-z0-9._-] without surrounding whitespace." $where (kindOf .key_id)) -}}
{{- end -}}
{{- $keyId := .key_id -}}
{{- if or (not (trim $keyId)) (not (mustRegexMatch "^[A-Za-z0-9._-]+$" (trim $keyId))) (ne $keyId (trim $keyId)) }}
{{- fail (printf "Security error: key_id in %s is required and must contain only [A-Za-z0-9._-] without surrounding whitespace." $where) }}
{{- end }}
{{- end }}

{{/*
Validates that `value` is strictly a YAML/JSON boolean (true or false),
preventing string injection into bare boolean TOML fields (e.g. `privacy_log`,
`private`, `keep_health_session`).
*/}}
{{- define "uncrowned-king.validate_bool" -}}
{{- if not (kindIs "bool" .value) -}}
{{- fail (printf "%s must be a boolean (true or false, got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a non-negative whole integer (accepting int, int64,
uint64 within signed 64-bit range, or exact whole-number float64 <= 2^53 - 1).
Rejects strings (which Sprig `int64` would otherwise coerce silently to 0),
booleans, negative numbers, fractional floats (e.g. 443.5), NaN/Inf, and
out-of-range floats.
*/}}
{{- define "uncrowned-king.validate_non_negative_int" -}}
{{- $val := .value -}}
{{- $where := .where -}}
{{- if not (or (kindIs "int" $val) (kindIs "int64" $val) (kindIs "uint64" $val) (kindIs "float64" $val)) -}}
{{- fail (printf "%s must be a non-negative integer (got %s)" $where (kindOf $val)) -}}
{{- end -}}
{{- if kindIs "float64" $val -}}
{{- if or (lt $val 0.0) (gt $val 9007199254740991.0) (ne (float64 (int64 $val)) $val) -}}
{{- fail (printf "%s must be a non-negative integer" $where) -}}
{{- end -}}
{{- else if kindIs "uint64" $val -}}
{{- if lt (int64 $val) 0 -}}
{{- fail (printf "%s exceeds maximum supported integer range" $where) -}}
{{- end -}}
{{- else if lt (int64 $val) 0 -}}
{{- fail (printf "%s must be a non-negative integer" $where) -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional Kubernetes Secret name value. Allows nil/unset or empty
string `""` (meaning unset), but rejects non-strings, whitespace-only values
(e.g. `"   "`), surrounding whitespace, or embedded whitespace/control characters
that could bypass required-secret checks or inject YAML.
*/}}
{{- define "uncrowned-king.validate_optional_secret_name" -}}
{{- $val := .value -}}
{{- $where := .where -}}
{{- if not (kindIs "invalid" $val) -}}
{{- if not (kindIs "string" $val) -}}
{{- fail (printf "%s must be a string (got %s)" $where (kindOf $val)) -}}
{{- end -}}
{{- if ne $val "" -}}
{{- $trimmed := trim $val -}}
{{- if or (empty $trimmed) (ne $trimmed $val) -}}
{{- fail (printf "%s must not be whitespace-only or have surrounding whitespace" $where) -}}
{{- end -}}
{{- if mustRegexMatch "[\\x00-\\x20\\x7f]" $val -}}
{{- fail (printf "%s must not contain whitespace or control characters" $where) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a single-line non-empty string with no CR/LF or
control characters, preventing YAML injection in Deployment/DaemonSet/Service
fields.
*/}}
{{- define "uncrowned-king.validate_single_line_string" -}}
{{- $val := .value -}}
{{- $where := .where -}}
{{- if not (kindIs "string" $val) -}}
{{- fail (printf "%s must be a string (got %s)" $where (kindOf $val)) -}}
{{- end -}}
{{- if or (empty (trim $val)) (ne $val (trim $val)) (mustRegexMatch "[\\r\\n\\x00-\\x1f\\x7f]" $val) -}}
{{- fail (printf "%s must be a non-empty single-line string without surrounding whitespace or control characters" $where) -}}
{{- end -}}
{{- end -}}

{{/*
Validates a PodDisruptionBudget `minAvailable` value: accepts either a
non-negative whole integer or a valid percentage string in `0%..=100%`.
*/}}
{{- define "uncrowned-king.validate_pdb_min_available" -}}
{{- $val := .value -}}
{{- $where := .where -}}
{{- if kindIs "string" $val -}}
{{- if not (mustRegexMatch "^(100|[1-9]?[0-9])%$" $val) -}}
{{- fail (printf "%s must be a non-negative integer or a percentage in 0%%..=100%%" $where) -}}
{{- end -}}
{{- else -}}
{{- include "uncrowned-king.validate_non_negative_int" (dict "value" $val "where" $where) -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a valid TCP/UDP integer port in `1..=65535`.
*/}}
{{- define "uncrowned-king.validate_port" -}}
{{- include "uncrowned-king.validate_non_negative_int" . -}}
{{- $p := int64 .value -}}
{{- if or (lt $p 1) (gt $p 65535) -}}
{{- fail (printf "%s must be an integer port between 1 and 65535 (got %d)" .where $p) -}}
{{- end -}}
{{- end -}}

{{/*
Validates an RFC 4291 IPv6 literal (with optional `::` zero-compression and
optional trailing embedded dotted-decimal IPv4 address) and returns its
canonical lowercase 8-hextet form (`hhhh:hhhh:hhhh:hhhh:hhhh:hhhh:hhhh:hhhh`).
Calls `fail` with `.message` on any malformed IPv6 input (e.g. `:::`, `:`,
`..:..`, 5-hex groups, `>8` groups, `<8` groups without `::`, `8` groups with
`::`, non-trailing embedded IPv4, or out-of-range/leading-zero IPv4 octets).
*/}}
{{- define "uncrowned-king.expand_ipv6" -}}
{{- $ip := lower (toString .ip) -}}
{{- $msg := .message -}}
{{- if or (empty $ip) (not (contains ":" $ip)) (not (mustRegexMatch "^[0-9a-f:.]+$" $ip)) (eq $ip ":") (contains ":::" $ip) (mustRegexMatch "^:[^:]" $ip) (mustRegexMatch "[^:]:$" $ip) -}}
{{- fail $msg -}}
{{- end -}}
{{- $halves := splitList "::" $ip -}}
{{- if gt (len $halves) 2 -}}
{{- fail $msg -}}
{{- end -}}
{{- $hasCompress := eq (len $halves) 2 -}}
{{- $leftRaw := index $halves 0 -}}
{{- $rightRaw := "" -}}
{{- if $hasCompress -}}
{{- $rightRaw = index $halves 1 -}}
{{- if contains "." $leftRaw -}}
{{- fail $msg -}}
{{- end -}}
{{- end -}}
{{- $v4Re := "^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3}$" -}}
{{- $leftGroups := list -}}
{{- if ne $leftRaw "" -}}
{{- $leftGroups = splitList ":" $leftRaw -}}
{{- end -}}
{{- $rightGroups := list -}}
{{- if ne $rightRaw "" -}}
{{- $rightGroups = splitList ":" $rightRaw -}}
{{- end -}}
{{- $leftHextets := list -}}
{{- $leftLen := len $leftGroups -}}
{{- range $idx, $seg := $leftGroups -}}
{{- if and (not $hasCompress) (eq $idx (sub $leftLen 1)) (contains "." $seg) -}}
{{- if not (mustRegexMatch $v4Re $seg) -}}
{{- fail $msg -}}
{{- end -}}
{{- $octs := splitList "." $seg -}}
{{- $h1 := printf "%04x" (add (mul (atoi (index $octs 0)) 256) (atoi (index $octs 1))) -}}
{{- $h2 := printf "%04x" (add (mul (atoi (index $octs 2)) 256) (atoi (index $octs 3))) -}}
{{- $leftHextets = append $leftHextets $h1 -}}
{{- $leftHextets = append $leftHextets $h2 -}}
{{- else -}}
{{- if not (mustRegexMatch "^[0-9a-f]{1,4}$" $seg) -}}
{{- fail $msg -}}
{{- end -}}
{{- $leftHextets = append $leftHextets (printf "%s%s" (repeat (int (sub 4 (len $seg))) "0") $seg) -}}
{{- end -}}
{{- end -}}
{{- $rightHextets := list -}}
{{- $rightLen := len $rightGroups -}}
{{- range $idx, $seg := $rightGroups -}}
{{- if and (eq $idx (sub $rightLen 1)) (contains "." $seg) -}}
{{- if not (mustRegexMatch $v4Re $seg) -}}
{{- fail $msg -}}
{{- end -}}
{{- $octs := splitList "." $seg -}}
{{- $h1 := printf "%04x" (add (mul (atoi (index $octs 0)) 256) (atoi (index $octs 1))) -}}
{{- $h2 := printf "%04x" (add (mul (atoi (index $octs 2)) 256) (atoi (index $octs 3))) -}}
{{- $rightHextets = append $rightHextets $h1 -}}
{{- $rightHextets = append $rightHextets $h2 -}}
{{- else -}}
{{- if not (mustRegexMatch "^[0-9a-f]{1,4}$" $seg) -}}
{{- fail $msg -}}
{{- end -}}
{{- $rightHextets = append $rightHextets (printf "%s%s" (repeat (int (sub 4 (len $seg))) "0") $seg) -}}
{{- end -}}
{{- end -}}
{{- $total := add (len $leftHextets) (len $rightHextets) -}}
{{- if $hasCompress -}}
{{- if ge $total 8 -}}
{{- fail $msg -}}
{{- end -}}
{{- else if ne $total 8 -}}
{{- fail $msg -}}
{{- end -}}
{{- $zeros := list -}}
{{- range $_ := until (int (sub 8 $total)) -}}
{{- $zeros = append $zeros "0000" -}}
{{- end -}}
{{- $full := concat $leftHextets $zeros $rightHextets -}}
{{- join ":" $full -}}
{{- end -}}

{{/*
Validates that a host:port listen address explicitly targets `port` using
either a strict RFC 4291 bracketed IPv6 literal (`[...]:port`) or a non-colon,
non-bracket host (`host:port`), rejecting malformed IPv6 brackets (`[]:port`,
`[:::]:port`, `[:]:port`, `[..:..]:port`, `[1.2.3.4:5]:port`, 9-group IPv6,
whitespace inside brackets), bracketed non-IPv6 placeholders, unbracketed IPv6
(`::8443`), bare `:port`, or port mismatches.
*/}}
{{- define "uncrowned-king.validate_listen_port" -}}
{{- $addr := trim (toString .addr) -}}
{{- $port := int64 .port -}}
{{- $msg := .message -}}
{{- if hasPrefix "[" $addr -}}
{{- if not (mustRegexMatch (printf "^\\[[^\\[\\]\\s]+\\]:%d$" $port) $addr) -}}
{{- fail $msg -}}
{{- end -}}
{{- $suffix := printf "]:%d" $port -}}
{{- $inner := trimPrefix "[" (trimSuffix $suffix $addr) -}}
{{- $_ := include "uncrowned-king.expand_ipv6" (dict "ip" $inner "message" $msg) -}}
{{- else -}}
{{- if not (mustRegexMatch (printf "^[^:\\s\\[\\]]+:%d$" $port) $addr) -}}
{{- fail $msg -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates that a non-empty observability_listen address does not bind to:
- a bracketed __POD_IP__ placeholder (which bypasses stage-config's sed rewrite);
- any IPv4/IPv6 wildcard or 0.0.0.0/8 unspecified address (including RFC 4291
  canonicalized IPv4-mapped IPv6 forms like `[0:0:0:0:0:ffff::]` / `[::ffff:0:0]`);
- non-canonical numeric/octal/hex/shorthand `inet_aton` IPv4 notation (such as
  `000.000.000.000`, `0x0`, `0.0`, `0x7f.0.0.1`, `127.1`, `2130706433`);
- any loopback address (`127.0.0.0/8`, `localhost`, `localhost.`, `[::1]`,
  `[::ffff:127.0.0.0/8]`) unreachable by kubelet podIP probes and metrics Services.
*/}}
{{- define "uncrowned-king.validate_observability_host" -}}
{{- $addr := trim (toString .addr) -}}
{{- $where := .where -}}
{{- $rawHost := regexReplaceAll ":[0-9]+$" $addr "" -}}
{{- $host := lower $rawHost -}}
{{- if eq $rawHost "[__POD_IP__]" -}}
{{- fail (printf "Configuration error: %s must use unbracketed __POD_IP__:<port> (stage-config brackets IPv6 POD_IP automatically)" $where) -}}
{{- end -}}
{{- if or (hasPrefix "[" $rawHost) (hasSuffix "]" $rawHost) -}}
{{- if not (mustRegexMatch "^\\[[^\\[\\]\\s]+\\]$" $rawHost) -}}
{{- fail (printf "Configuration error: %s has malformed bracketed IPv6 host %q" $where $rawHost) -}}
{{- end -}}
{{- $inner := trimPrefix "[" (trimSuffix "]" $rawHost) -}}
{{- $canon := include "uncrowned-king.expand_ipv6" (dict "ip" $inner "message" (printf "Configuration error: %s has invalid IPv6 host %q" $where $rawHost)) -}}
{{- if or (eq $canon "0000:0000:0000:0000:0000:0000:0000:0000") (hasPrefix "0000:0000:0000:0000:0000:ffff:00" $canon) (and (hasPrefix "0000:0000:0000:0000:0000:0000:00" $canon) (ne $canon "0000:0000:0000:0000:0000:0000:0000:0001")) -}}
{{- fail (printf "Security error: %s must not bind to a wildcard or unspecified address (%q); use __POD_IP__:<port>" $where $rawHost) -}}
{{- end -}}
{{- if or (eq $canon "0000:0000:0000:0000:0000:0000:0000:0001") (hasPrefix "0000:0000:0000:0000:0000:ffff:7f" $canon) -}}
{{- fail (printf "Configuration error: %s must not bind to loopback (%q) when Kubernetes HTTP probes target the pod IP; use __POD_IP__:<port> or leave empty to disable observability" $where $rawHost) -}}
{{- end -}}
{{- else if ne $rawHost "__POD_IP__" -}}
{{- if contains ":" $rawHost -}}
{{- fail (printf "Configuration error: %s IPv6 addresses must be bracketed as [ipv6]:<port> (got %q)" $where $addr) -}}
{{- end -}}
{{- $stripped := regexReplaceAll "\\.+$" $host "" -}}
{{- if or (eq $stripped "localhost") (hasSuffix ".localhost" $stripped) -}}
{{- fail (printf "Configuration error: %s must not bind to loopback (%q) when Kubernetes HTTP probes target the pod IP; use __POD_IP__:<port> or leave empty to disable observability" $where $rawHost) -}}
{{- end -}}
{{- $v4CanonRe := "^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3}$" -}}
{{- if mustRegexMatch $v4CanonRe $host -}}
{{- if hasPrefix "0." $host -}}
{{- fail (printf "Security error: %s must not bind to a wildcard or 0.0.0.0/8 unspecified address (%q); use __POD_IP__:<port>" $where $rawHost) -}}
{{- end -}}
{{- if hasPrefix "127." $host -}}
{{- fail (printf "Configuration error: %s must not bind to loopback (%q) when Kubernetes HTTP probes target the pod IP; use __POD_IP__:<port> or leave empty to disable observability" $where $rawHost) -}}
{{- end -}}
{{- else if not (empty $stripped) -}}
{{- $parts := splitList "." $stripped -}}
{{- $allNumeric := true -}}
{{- range $part := $parts -}}
{{- if not (mustRegexMatch "^(0x[0-9a-f]+|[0-9]+)$" $part) -}}
{{- $allNumeric = false -}}
{{- end -}}
{{- end -}}
{{- if $allNumeric -}}
{{- fail (printf "Security error: %s must not use non-canonical numeric/inet_aton IPv4 notation (%q); use __POD_IP__:<port> or a canonical IP address" $where $rawHost) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a strict IPv4 or RFC 4291 IPv6 CIDR string (e.g.
203.0.113.10/32, 2001:db8::/64, or ::ffff:192.0.2.0/120) without whitespace,
leading-zero IPv4 octets, or control characters.
*/}}
{{- define "uncrowned-king.validate_cidr" -}}
{{- include "uncrowned-king.validate_single_line_string" . -}}
{{- $val := .value -}}
{{- $where := .where -}}
{{- $errMsg := printf "Configuration error: %s must be a valid IPv4 or IPv6 CIDR (got %q)" $where $val -}}
{{- if or (mustRegexMatch "\\s" $val) (ne (len (splitList "/" $val)) 2) -}}
{{- fail $errMsg -}}
{{- end -}}
{{- $parts := splitList "/" $val -}}
{{- $ip := index $parts 0 -}}
{{- $prefix := index $parts 1 -}}
{{- $v4CanonRe := "^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])){3}$" -}}
{{- if mustRegexMatch $v4CanonRe $ip -}}
{{- if not (mustRegexMatch "^(3[0-2]|[12][0-9]|[0-9])$" $prefix) -}}
{{- fail $errMsg -}}
{{- end -}}
{{- else if contains ":" $ip -}}
{{- if not (mustRegexMatch "^(12[0-8]|1[01][0-9]|[1-9][0-9]|[0-9])$" $prefix) -}}
{{- fail $errMsg -}}
{{- end -}}
{{- $_ := include "uncrowned-king.expand_ipv6" (dict "ip" $ip "message" $errMsg) -}}
{{- else -}}
{{- fail $errMsg -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional Kubernetes annotation mapping (`map[string]string`):
keys must be non-empty single-line strings and values must be strings (multiline
strings are allowed and safely block-encoded by `toYaml`, while ints/bools/nulls
and nested maps/slices are rejected).
*/}}
{{- define "uncrowned-king.validate_optional_annotation_map" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "map" .value) -}}
{{- fail (printf "%s must be a mapping of string key/value pairs (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- $where := .where -}}
{{- range $k, $v := .value -}}
{{- include "uncrowned-king.validate_single_line_string" (dict "value" $k "where" (printf "%s key %q" $where $k)) -}}
{{- if not (kindIs "string" $v) -}}
{{- fail (printf "%s.%s must be a string (got %s)" $where $k (kindOf $v)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional Kubernetes label/nodeSelector mapping (`map[string]string`
with single-line keys and single-line string values).
*/}}
{{- define "uncrowned-king.validate_optional_label_map" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "map" .value) -}}
{{- fail (printf "%s must be a mapping of single-line string key/value pairs (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- $where := .where -}}
{{- range $k, $v := .value -}}
{{- include "uncrowned-king.validate_single_line_string" (dict "value" $k "where" (printf "%s key %q" $where $k)) -}}
{{- include "uncrowned-king.validate_single_line_string" (dict "value" $v "where" (printf "%s.%s" $where $k)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional list of mapping objects (e.g. `global.imagePullSecrets`,
`server.tolerations`).
*/}}
{{- define "uncrowned-king.validate_optional_slice_of_maps" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "slice" .value) -}}
{{- fail (printf "%s must be a list of mappings (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- $where := .where -}}
{{- range $idx, $item := .value -}}
{{- if not (kindIs "map" $item) -}}
{{- fail (printf "%s[%d] must be a mapping (got %s)" $where $idx (kindOf $item)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional Kubernetes `imagePullSecrets` list (`[]LocalObjectReference`):
each item must be a mapping containing only a non-empty single-line string `name`.
*/}}
{{- define "uncrowned-king.validate_optional_image_pull_secrets" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "slice" .value) -}}
{{- fail (printf "%s must be a list of mappings (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- $where := .where -}}
{{- range $idx, $item := .value -}}
{{- if not (kindIs "map" $item) -}}
{{- fail (printf "%s[%d] must be a mapping (got %s)" $where $idx (kindOf $item)) -}}
{{- end -}}
{{- range $k, $_ := $item -}}
{{- if ne $k "name" -}}
{{- fail (printf "Unknown %s[%d] field %q (known fields: name); refusing to silently ignore it" $where $idx $k) -}}
{{- end -}}
{{- end -}}
{{- if or (not (hasKey $item "name")) (kindIs "invalid" $item.name) -}}
{{- fail (printf "%s[%d].name must be a non-empty single-line string" $where $idx) -}}
{{- end -}}
{{- include "uncrowned-king.validate_single_line_string" (dict "value" $item.name "where" (printf "%s[%d].name" $where $idx)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional Kubernetes `resources` block (`corev1.ResourceRequirements`):
allows only known top-level keys (`limits`, `requests`, `claims`); `limits` and
`requests` values must be non-empty single-line quantity strings or non-negative
numbers (rejecting booleans, nulls, maps, and slices).
*/}}
{{- define "uncrowned-king.validate_optional_resources" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "map" .value) -}}
{{- fail (printf "%s must be a mapping (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- $where := .where -}}
{{- $knownResFields := list "limits" "requests" "claims" -}}
{{- range $rk, $_ := .value -}}
{{- if not (has $rk $knownResFields) -}}
{{- fail (printf "Unknown %s field %q (known fields: limits, requests, claims); refusing to silently ignore it" $where $rk) -}}
{{- end -}}
{{- end -}}
{{- range $section := list "limits" "requests" -}}
{{- if and (hasKey $.value $section) (not (kindIs "invalid" (index $.value $section))) -}}
{{- $secMap := index $.value $section -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" $secMap "where" (printf "%s.%s" $where $section)) -}}
{{- range $qk, $qv := $secMap -}}
{{- include "uncrowned-king.validate_single_line_string" (dict "value" $qk "where" (printf "%s.%s key %q" $where $section $qk)) -}}
{{- if kindIs "string" $qv -}}
{{- include "uncrowned-king.validate_single_line_string" (dict "value" $qv "where" (printf "%s.%s.%s" $where $section $qk)) -}}
{{- else if or (kindIs "int" $qv) (kindIs "int64" $qv) (kindIs "uint64" $qv) (kindIs "float64" $qv) -}}
{{- if and (kindIs "float64" $qv) (lt $qv 0.0) -}}
{{- fail (printf "%s.%s.%s must be a non-negative resource quantity" $where $section $qk) -}}
{{- else if and (or (kindIs "int" $qv) (kindIs "int64" $qv)) (lt (int64 $qv) 0) -}}
{{- fail (printf "%s.%s.%s must be a non-negative resource quantity" $where $section $qk) -}}
{{- end -}}
{{- else -}}
{{- fail (printf "%s.%s.%s must be a resource quantity string or number (got %s)" $where $section $qk (kindOf $qv)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .value "claims") (not (kindIs "invalid" .value.claims)) -}}
{{- include "uncrowned-king.validate_optional_slice_of_maps" (dict "value" .value.claims "where" (printf "%s.claims" $where)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a whole percentage integer in `1..=100` (e.g. HPA
utilization targets).
*/}}
{{- define "uncrowned-king.validate_percentage_int" -}}
{{- include "uncrowned-king.validate_non_negative_int" . -}}
{{- $pct := int64 .value -}}
{{- if or (lt $pct 1) (gt $pct 100) -}}
{{- fail (printf "%s must be an integer between 1 and 100 (got %d)" .where $pct) -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a string matching one of `allowed`.
*/}}
{{- define "uncrowned-king.validate_enum" -}}
{{- if or (not (kindIs "string" .value)) (not (has .value .allowed)) -}}
{{- fail (printf "%s must be one of %s" .where (join ", " .allowed)) -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a strict RFC 1123 DNS label (`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`),
first applying single-line string validation to reject newlines, control
characters, and surrounding whitespace.
*/}}
{{- define "uncrowned-king.validate_dns_label" -}}
{{- include "uncrowned-king.validate_single_line_string" . -}}
{{- if not (mustRegexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" .value) -}}
{{- fail (printf "%s must be a valid RFC 1123 DNS label matching ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ (got %q)" .where .value) -}}
{{- end -}}
{{- end -}}

{{/*
Validates that `value` is a strict RFC 1035 DNS label (`^[a-z]([a-z0-9-]*[a-z0-9])?$`)
as required for Kubernetes Service metadata.name prefixes, first applying
single-line string validation to reject newlines, control characters, and
surrounding whitespace.
*/}}
{{- define "uncrowned-king.validate_dns1035_label" -}}
{{- include "uncrowned-king.validate_single_line_string" . -}}
{{- if not (mustRegexMatch "^[a-z]([a-z0-9-]*[a-z0-9])?$" .value) -}}
{{- fail (printf "%s must be a valid RFC 1035 DNS label matching ^[a-z]([a-z0-9-]*[a-z0-9])?$ (got %q)" .where .value) -}}
{{- end -}}
{{- end -}}

{{/*
Validates an optional single-line string field (allows unset/nil or empty string `""`,
rejects non-strings, whitespace-only values, surrounding whitespace, or control chars).
*/}}
{{- define "uncrowned-king.validate_optional_single_line_string" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "string" .value) -}}
{{- fail (printf "%s must be a string (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- if ne .value "" -}}
{{- include "uncrowned-king.validate_single_line_string" . -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates that an optional toggle (when set and non-nil) is strictly a YAML/JSON
boolean (true or false), rejecting truthy strings like "false".
*/}}
{{- define "uncrowned-king.validate_optional_bool" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- include "uncrowned-king.validate_bool" . -}}
{{- end -}}
{{- end -}}

{{/*
Validates that an optional mapping value (when set and non-nil) is strictly a
YAML/JSON map, preventing falsy non-map values (`false`, `0`, `""`, `[]`) from
silently bypassing sub-sections and preventing non-map values from crashing
downstream `hasKey` or `range` expressions.
*/}}
{{- define "uncrowned-king.validate_optional_map" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if not (kindIs "map" .value) -}}
{{- fail (printf "%s must be a mapping (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validates that a required mapping value (when its owning component is enabled)
is strictly a YAML/JSON map, failing closed on `null`/unset or non-map values
so downstream field access never triggers Go `nil pointer` runtime errors.
*/}}
{{- define "uncrowned-king.validate_required_map" -}}
{{- if not (kindIs "map" .value) -}}
{{- fail (printf "%s must be a mapping (got %s)" .where (kindOf .value)) -}}
{{- end -}}
{{- end -}}

{{/*
Validates all chart-level structural maps and boolean feature toggles before any
template evaluates them in `hasKey`, `range`, or Go `if` conditions, preventing
falsy non-maps from silently disabling sections, `null` required sub-maps from
triggering `nil pointer` crashes, and string `"false"` from acting as truthy.
*/}}
{{- define "uncrowned-king.validate_chart_toggles" -}}
{{- if hasKey .Values "global" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.global "where" "global") -}}
{{- if and (kindIs "map" .Values.global) (hasKey .Values.global "imagePullSecrets") -}}
{{- include "uncrowned-king.validate_optional_image_pull_secrets" (dict "value" .Values.global.imagePullSecrets "where" "global.imagePullSecrets") -}}
{{- end -}}
{{- end -}}
{{- if hasKey .Values "server" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server "where" "server") -}}
{{- end -}}
{{- if kindIs "map" .Values.server -}}
{{- if hasKey .Values.server "enabled" -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.server.enabled "where" "server.enabled") -}}
{{- end -}}
{{- if hasKey .Values.server "requireStealth" -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.server.requireStealth "where" "server.requireStealth") -}}
{{- end -}}
{{- if hasKey .Values.server "resources" -}}
{{- include "uncrowned-king.validate_optional_resources" (dict "value" .Values.server.resources "where" "server.resources") -}}
{{- end -}}
{{- if hasKey .Values.server "nodeSelector" -}}
{{- include "uncrowned-king.validate_optional_label_map" (dict "value" .Values.server.nodeSelector "where" "server.nodeSelector") -}}
{{- end -}}
{{- if hasKey .Values.server "affinity" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server.affinity "where" "server.affinity") -}}
{{- end -}}
{{- if hasKey .Values.server "tolerations" -}}
{{- include "uncrowned-king.validate_optional_slice_of_maps" (dict "value" .Values.server.tolerations "where" "server.tolerations") -}}
{{- end -}}
{{- range $srvMap := list "metricsService" "autoscaling" "podDisruptionBudget" "service" "image" "config" "policy" -}}
{{- if hasKey $.Values.server $srvMap -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" (index $.Values.server $srvMap) "where" (printf "server.%s" $srvMap)) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.server "service") (kindIs "map" .Values.server.service) (hasKey .Values.server.service "annotations") -}}
{{- include "uncrowned-king.validate_optional_annotation_map" (dict "value" .Values.server.service.annotations "where" "server.service.annotations") -}}
{{- end -}}
{{- if and (hasKey .Values.server "metricsService") (kindIs "map" .Values.server.metricsService) (hasKey .Values.server.metricsService "annotations") -}}
{{- include "uncrowned-king.validate_optional_annotation_map" (dict "value" .Values.server.metricsService.annotations "where" "server.metricsService.annotations") -}}
{{- end -}}
{{- if and (hasKey .Values.server "service") (kindIs "map" .Values.server.service) (hasKey .Values.server.service "ports") -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server.service.ports "where" "server.service.ports") -}}
{{- if kindIs "map" .Values.server.service.ports -}}
{{- if hasKey .Values.server.service.ports "tls" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server.service.ports.tls "where" "server.service.ports.tls") -}}
{{- end -}}
{{- if hasKey .Values.server.service.ports "quic" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server.service.ports.quic "where" "server.service.ports.quic") -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.server "config") (kindIs "map" .Values.server.config) -}}
{{- if hasKey .Values.server.config "limits" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server.config.limits "where" "server.config.limits") -}}
{{- end -}}
{{- if hasKey .Values.server.config "stealth" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.server.config.stealth "where" "server.config.stealth") -}}
{{- end -}}
{{- end -}}
{{- if .Values.server.enabled -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.server.config "where" "server.config") -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.server.image "where" "server.image") -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.server.service "where" "server.service") -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.server.service.ports "where" "server.service.ports") -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.server.service.ports.tls "where" "server.service.ports.tls") -}}
{{- $serverStealthActive := and (hasKey .Values.server.config "stealth") (kindIs "map" .Values.server.config.stealth) (not (empty .Values.server.config.stealth)) -}}
{{- $serverQuicActive := and (not $serverStealthActive) (hasKey .Values.server.config "quic_listen") (kindIs "string" .Values.server.config.quic_listen) (not (empty (trim .Values.server.config.quic_listen))) -}}
{{- if $serverQuicActive -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.server.service.ports.quic "where" "server.service.ports.quic") -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.server "metricsService") (kindIs "map" .Values.server.metricsService) (hasKey .Values.server.metricsService "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.server.metricsService.enabled "where" "server.metricsService.enabled") -}}
{{- end -}}
{{- if and (hasKey .Values.server "autoscaling") (kindIs "map" .Values.server.autoscaling) (hasKey .Values.server.autoscaling "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.server.autoscaling.enabled "where" "server.autoscaling.enabled") -}}
{{- end -}}
{{- if and (hasKey .Values.server "podDisruptionBudget") (kindIs "map" .Values.server.podDisruptionBudget) (hasKey .Values.server.podDisruptionBudget "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.server.podDisruptionBudget.enabled "where" "server.podDisruptionBudget.enabled") -}}
{{- end -}}
{{- end -}}
{{- if hasKey .Values "client" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.client "where" "client") -}}
{{- end -}}
{{- if kindIs "map" .Values.client -}}
{{- if hasKey .Values.client "enabled" -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.client.enabled "where" "client.enabled") -}}
{{- end -}}
{{- if hasKey .Values.client "requireStealth" -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.client.requireStealth "where" "client.requireStealth") -}}
{{- end -}}
{{- if hasKey .Values.client "resources" -}}
{{- include "uncrowned-king.validate_optional_resources" (dict "value" .Values.client.resources "where" "client.resources") -}}
{{- end -}}
{{- range $cliMap := list "service" "metricsService" "readinessProbe" "podDisruptionBudget" "image" "config" "socks5" "metrics" -}}
{{- if hasKey $.Values.client $cliMap -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" (index $.Values.client $cliMap) "where" (printf "client.%s" $cliMap)) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.client "service") (kindIs "map" .Values.client.service) (hasKey .Values.client.service "annotations") -}}
{{- include "uncrowned-king.validate_optional_annotation_map" (dict "value" .Values.client.service.annotations "where" "client.service.annotations") -}}
{{- end -}}
{{- if and (hasKey .Values.client "metricsService") (kindIs "map" .Values.client.metricsService) (hasKey .Values.client.metricsService "annotations") -}}
{{- include "uncrowned-king.validate_optional_annotation_map" (dict "value" .Values.client.metricsService.annotations "where" "client.metricsService.annotations") -}}
{{- end -}}
{{- if and (hasKey .Values.client "config") (kindIs "map" .Values.client.config) (hasKey .Values.client.config "stealth") -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.client.config.stealth "where" "client.config.stealth") -}}
{{- end -}}
{{- if .Values.client.enabled -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.client.config "where" "client.config") -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.client.image "where" "client.image") -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.client.socks5 "where" "client.socks5") -}}
{{- $clientObsActive := and (hasKey .Values.client.config "observability_listen") (kindIs "string" .Values.client.config.observability_listen) (not (empty (trim .Values.client.config.observability_listen))) -}}
{{- if $clientObsActive -}}
{{- include "uncrowned-king.validate_required_map" (dict "value" .Values.client.metrics "where" "client.metrics") -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.client "service") (kindIs "map" .Values.client.service) (hasKey .Values.client.service "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.client.service.enabled "where" "client.service.enabled") -}}
{{- end -}}
{{- if and (hasKey .Values.client "metricsService") (kindIs "map" .Values.client.metricsService) (hasKey .Values.client.metricsService "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.client.metricsService.enabled "where" "client.metricsService.enabled") -}}
{{- end -}}
{{- if and (hasKey .Values.client "readinessProbe") (kindIs "map" .Values.client.readinessProbe) (hasKey .Values.client.readinessProbe "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.client.readinessProbe.enabled "where" "client.readinessProbe.enabled") -}}
{{- end -}}
{{- if and (hasKey .Values.client "podDisruptionBudget") (kindIs "map" .Values.client.podDisruptionBudget) (hasKey .Values.client.podDisruptionBudget "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.client.podDisruptionBudget.enabled "where" "client.podDisruptionBudget.enabled") -}}
{{- end -}}
{{- end -}}
{{- if hasKey .Values "serviceMonitor" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.serviceMonitor "where" "serviceMonitor") -}}
{{- end -}}
{{- if kindIs "map" .Values.serviceMonitor -}}
{{- if hasKey .Values.serviceMonitor "enabled" -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.serviceMonitor.enabled "where" "serviceMonitor.enabled") -}}
{{- end -}}
{{- if hasKey .Values.serviceMonitor "labels" -}}
{{- include "uncrowned-king.validate_optional_label_map" (dict "value" .Values.serviceMonitor.labels "where" "serviceMonitor.labels") -}}
{{- end -}}
{{- if hasKey .Values.serviceMonitor "client" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.serviceMonitor.client "where" "serviceMonitor.client") -}}
{{- end -}}
{{- if and (hasKey .Values.serviceMonitor "client") (kindIs "map" .Values.serviceMonitor.client) (hasKey .Values.serviceMonitor.client "enabled") -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.serviceMonitor.client.enabled "where" "serviceMonitor.client.enabled") -}}
{{- end -}}
{{- end -}}
{{- if hasKey .Values "networkPolicy" -}}
{{- include "uncrowned-king.validate_optional_map" (dict "value" .Values.networkPolicy "where" "networkPolicy") -}}
{{- end -}}
{{- if kindIs "map" .Values.networkPolicy -}}
{{- if hasKey .Values.networkPolicy "enabled" -}}
{{- include "uncrowned-king.validate_optional_bool" (dict "value" .Values.networkPolicy.enabled "where" "networkPolicy.enabled") -}}
{{- end -}}
{{- end -}}
{{- end -}}
