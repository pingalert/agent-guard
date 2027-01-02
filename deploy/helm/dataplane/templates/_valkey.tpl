{{- /*
the Valkey ACL user and TLS settings of one binary, beside its <PREFIX>VALKEY_ADDR and password. Call with
(dict "prefix" "CONTROL_API_" "root" $). Nothing renders while valkey.username is empty and valkey.tls.enabled is
false, so a chart without these keys renders as before. The in-chart Valkey serves no TLS: TLS needs an external
Valkey (valkey.externalHost; makes it required in prod-saas, dedicated and hybrid-dp) and a CA Secret
(valkey.tls.caSecretName), which stays required: the control-api image trusts only the public CA roots, so a
Valkey with a private CA needs its CA there.
*/ -}}
{{- define "platform.valkey.env" -}}
{{- $v := .root.Values.valkey -}}
{{- $tls := $v.tls | default dict -}}
{{- if $v.username }}
- name: {{ printf "%sVALKEY_USERNAME" .prefix }}
  value: {{ $v.username | quote }}
{{- end }}
{{- if $tls.enabled }}
{{- if $v.enabled }}{{ fail "valkey.tls.enabled needs an external Valkey (valkey.enabled false and valkey.externalHost): the in-chart Valkey serves no TLS" }}{{ end }}
{{- if not $tls.caSecretName }}{{ fail "valkey.tls.caSecretName is required with valkey.tls.enabled: the control-api image trusts only the public CA roots, so a Valkey with a private CA needs its CA here" }}{{ end }}
- name: {{ printf "%sVALKEY_TLS" .prefix }}
  value: enabled
{{- if $tls.caSecretName }}
- name: {{ printf "%sVALKEY_TLS_CA_FILE" .prefix }}
  value: /var/run/secrets/valkey-tls-ca/ca.crt
{{- end }}
{{- if $tls.serverName }}
- name: {{ printf "%sVALKEY_TLS_SERVER_NAME" .prefix }}
  value: {{ $tls.serverName | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{- /* The CA bundle's volume mount and volume (Secret valkey.tls.caSecretName, key ca.crt), with TLS and a CA only. */ -}}
{{- define "platform.valkey.caMount" -}}
{{- $tls := .Values.valkey.tls | default dict -}}
{{- if and $tls.enabled $tls.caSecretName }}
- name: valkey-tls-ca
  mountPath: /var/run/secrets/valkey-tls-ca
  readOnly: true
{{- end }}
{{- end -}}

{{- define "platform.valkey.caVolume" -}}
{{- $tls := .Values.valkey.tls | default dict -}}
{{- if and $tls.enabled $tls.caSecretName }}
- name: valkey-tls-ca
  secret:
    secretName: {{ $tls.caSecretName | quote }}
    items:
      - key: ca.crt
        path: ca.crt
{{- end }}
{{- end -}}
