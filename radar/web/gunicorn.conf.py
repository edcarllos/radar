# Configuração do gunicorn para a API do Radar.
# Registro de acesso mínimo: hora, método, caminho SEM a query string, status e duração. Sem IP, sem user agent.
bind = "0.0.0.0:8080"
worker_class = "gthread"
workers = 2
threads = 4
max_requests = 5000
max_requests_jitter = 500
timeout = 30
graceful_timeout = 10
keepalive = 5
limit_request_line = 2048
limit_request_fields = 50
accesslog = "-"
errorlog = "-"
access_log_format = '%(t)s "%(m)s %(U)s" %(s)s %(M)sms'
forwarded_allow_ips = ""
proxy_allow_ips = ""
