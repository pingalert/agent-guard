# Reference recipe only: deterministic OCI packaging is performed by verify_minio_fixture.py.
# Internal local/CI fixture; upstream archived AGPLv3, legal review before distribution.
FROM scratch
COPY minio /minio
COPY LICENSE /LICENSE
COPY SOURCE-NOTICE /SOURCE-NOTICE
EXPOSE 9000
ENTRYPOINT ["/minio"]
