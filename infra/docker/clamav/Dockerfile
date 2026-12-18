FROM clamav/clamav:1.5.5@sha256:46eb6eaa5c37f92e472b9347090a5bb09f6d2ed57a0fce36af0843ddea98eddd

# On a constrained VPS, release the old engine before loading new signatures.
# Scans may pause during reload, and the API rejects uploads if no clean scan
# completes before its timeout. Freshclam skips its additional load test; an
# invalid database still leaves clamd unhealthy and uploads fail closed.
RUN sed -i 's/^#ConcurrentDatabaseReload no$/ConcurrentDatabaseReload no/' /etc/clamav/clamd.conf \
    && grep -qx 'ConcurrentDatabaseReload no' /etc/clamav/clamd.conf \
    && sed -i 's/^#TestDatabases no$/TestDatabases no/' /etc/clamav/freshclam.conf \
    && grep -qx 'TestDatabases no' /etc/clamav/freshclam.conf
