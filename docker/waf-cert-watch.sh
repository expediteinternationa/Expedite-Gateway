#!/bin/sh
set -eu

certificate_file=${SSL_CERT_FILE:-/etc/nginx/conf/server.crt}
private_key_file=${SSL_CERT_KEY_FILE:-/etc/nginx/conf/server.key}
status_file=${WAF_CERT_RELOAD_STATUS_FILE:-/etc/nginx/conf/.runtime/reloaded.sha256}
audit_directory=${MODSEC_AUDIT_STORAGE_DIR:-/var/log/modsecurity/audit}

mkdir -p "$(dirname "$status_file")"
mkdir -p "$audit_directory"
chown nginx:nginx "$audit_directory"
chmod 750 "$audit_directory"

fingerprint() {
  certificate_hash=$(sha256sum "$certificate_file" | cut -d ' ' -f 1)
  private_key_hash=$(sha256sum "$private_key_file" | cut -d ' ' -f 1)
  printf '%s:%s' "$certificate_hash" "$private_key_hash"
}

write_status() {
  status_tmp="${status_file}.$$"
  printf '%s\n' "$1" > "$status_tmp"
  mv "$status_tmp" "$status_file"
}

/docker-entrypoint.sh nginx -g 'daemon off;' &
nginx_pid=$!
trap 'kill -QUIT "$nginx_pid" 2>/dev/null || true; wait "$nginx_pid"; exit 0' TERM INT

current_fingerprint=$(fingerprint)
write_status "$current_fingerprint"

while kill -0 "$nginx_pid" 2>/dev/null; do
  sleep 1
  next_fingerprint=$(fingerprint)
  if [ "$next_fingerprint" = "$current_fingerprint" ]; then
    continue
  fi

  if nginx -t && nginx -s reload; then
    current_fingerprint=$next_fingerprint
    write_status "$current_fingerprint"
  else
    echo "WAF certificate changed but NGINX reload failed; the prior certificate remains active" >&2
  fi
done

wait "$nginx_pid"
