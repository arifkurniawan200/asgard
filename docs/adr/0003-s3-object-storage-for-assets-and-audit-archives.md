# 0003 — S3-Compatible Object Storage for App Icons and Audit Exports

Asgard stores uploaded Protected App icons and on-demand Audit Event export files (CSV/JSONL) in an external **S3-compatible object store** (Altare U3 with `UsePathStyle=true` and `Region="auto"`) behind a `port.ObjectStore` seam rather than on local container disks. Keeping uploaded files and generated exports outside local filesystem mounts ensures the Asgard application container remains stateless and ready to migrate across hosts or multi-replica deployments.

## Considered Options

- **Local Docker Volume for Uploads and Exports**: Zero external dependency, but breaks statelessness when moving to multiple replicas or upgrading across hosts.
- **Storing Binary Blobs in PostgreSQL**: Avoids object storage configuration, but bloats relational backups and database storage costs.

## Consequences

- Uploaded app icons are strictly validated by magic bytes and limited to safe raster formats (PNG, WebP, JPEG, ICO, max 512 KB)—raw SVG uploads are rejected to eliminate stored XSS risks.
- Audit export downloads use short-lived S3 presigned URLs or authenticated proxy streaming, and `port.ObjectStore` provides a local/memory adapter for offline tests.
