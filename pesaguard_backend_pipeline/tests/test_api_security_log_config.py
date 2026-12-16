from pathlib import Path


def test_nginx_access_log_excludes_query_strings_and_raw_request_line():
    api_root = Path(__file__).resolve().parents[2]
    configs = (
        api_root / "infra/nginx/pesaguard-api.conf",
        api_root / "infra/docker/nginx.conf",
        api_root / "pesaguard_backend_pipeline/infra/nginx/pesaguard-api.conf",
        api_root / "pesaguard_backend_pipeline/infra/docker/nginx.conf",
    )
    for config in configs:
        source = config.read_text(encoding="utf-8")
        assert '"$request_method $uri $server_protocol"' in source, config
        assert "access_log /var/log/nginx/api.pesaguard.access.log" in source, config
        assert '"$request"' not in source, config
        log_formats = [line for line in source.splitlines() if line.lstrip().startswith("log_format ")]
        assert log_formats and all("$request_uri" not in line for line in log_formats), config
