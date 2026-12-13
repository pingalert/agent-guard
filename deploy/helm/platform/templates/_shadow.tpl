{{- /*
the agp.shadow settings that control-api (the connector registry's allow-list and credential Secret,
 O-4) and the scheduled sync job (shadow-inventory-cron.yaml) both read. agp.shadow comes from
values-fragments/shadow.yaml and agp.shadow.saas_inventory from values-fragments/saas-inventory.yaml, each overlaid by
an operator -f value. Returns JSON: pack (modules.governance and agp.shadow on), cron (and agp.shadow.cron on),
schedule, saas (the pack and agp.shadow.saas_inventory on), hosts (egress_allowed_hosts) and secret
(auth_secret_name, the Secret whose key <tenant>.<name> is the credential tenants/<tenant>/shadow-connectors/<name>).
With saas on every allow-list entry must name port 443: both NetworkPolicies admit https only.
*/ -}}
{{- define "platform.shadow" -}}
{{- $values := .Values | toYaml | fromYaml -}}
{{- $fragment := fromYaml (.Files.Get "values-fragments/shadow.yaml") | default dict -}}
{{- $saasFragment := fromYaml (.Files.Get "values-fragments/saas-inventory.yaml") | default dict -}}
{{- $shadow := mergeOverwrite (deepCopy (dig "agp" "shadow" dict $fragment)) (dig "agp" "shadow" dict $values) -}}
{{- $saas := mergeOverwrite (deepCopy (dig "agp" "shadow" "saas_inventory" dict $saasFragment)) (dig "saas_inventory" dict $shadow) -}}
{{- $pack := and (dig "modules" "governance" "enabled" false $values) (dig "enabled" false $shadow) -}}
{{- $saasOn := and $pack (dig "enabled" false $saas) -}}
{{- $hosts := dig "egress_allowed_hosts" list $saas -}}
{{- if $saasOn }}
{{- range $hosts }}
{{- if not (regexMatch ":443$" .) }}
{{- fail (printf "agp.shadow.saas_inventory.egress_allowed_hosts entry %q: the shadow NetworkPolicies admit https port 443 only" .) }}
{{- end }}
{{- end }}
{{- end -}}
{{- dict "pack" $pack "cron" (and $pack (dig "cron" "enabled" false $shadow)) "schedule" (toString (dig "cron" "schedule" "" $shadow)) "saas" $saasOn "hosts" $hosts "secret" (toString (dig "auth_secret_name" "" $saas)) | toJson -}}
{{- end -}}
