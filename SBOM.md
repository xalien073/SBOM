SBOM


Core Principles for the Data Model
• Primary Entity: Application (the "App" anchor).
• Key Attribute: ITSI_Service_ID or ITBA_Reference — links to your observability/monitoring tools (e.g., Splunk ITSI entities).
• One-to-Many Relationships:
• App → Deployments/Workloads (OpenShift DeploymentConfig, Deployment, StatefulSet, etc.).
• Workload → Container Images.
• Image → Components/Packages/Libraries/Base Images (extracted via SBOM).
• Supporting Entities:
• ContainerImage (with digest, tag, base image, registry source).
• SoftwareComponent (packages, OS libs, language deps — with version, license, vulnerability status).
• BaseImageDependency (layered hierarchy).
• Cluster/Namespace context for OpenShift.
• Risk/Compliance scores.
Recommended Schema Style: Hybrid — Relational Core (for strong consistency & reporting) + Document/Graph Extensions (for flexible component trees & relationship traversal).
• Use PostgreSQL or a similar RDBMS for the core model.
• Store rich SBOM JSON in a JSONB column or dedicated document store (MongoDB/Couchbase) for components.
• Add Graph (Neo4j) for "impacted by" queries across apps.
High-Level ER Conceptual Model
• Application (AppID PK, Name, Owner, ITSI_Service_ID, BusinessUnit, Criticality)
• OpenShiftWorkload (WorkloadID PK, AppID FK, Namespace, Kind (Deployment/etc.), Replicas, ImageRefs)
• ContainerImage (ImageID PK, Digest, Tag, Registry, BaseImageID, PullPolicy, LastScanned)
• SoftwareComponent (ComponentID PK, ImageID FK, Name, Version, Type (OS/Py/npm/Java/etc.), License, Supplier, CPE, PURL)
• Vulnerability (VulnID, ComponentID FK, CVE, Severity, FixedInVersion)
• BaseImageLayer (for hierarchy tracking)
Normalization Note: Denormalize lightly for analytics (e.g., materialized views of "App → All Components").
Methodologies & Commands to Extract Packages/Libraries/Dependencies
On OpenShift (CRI-O runtime), you can't always rely on docker commands. Use Podman, Skopeo, Buildah, oc, and SBOM tools.
1. Inventory Running Workloads & Images (OpenShift-native)
Bash
Collapse
Wrap
Run
Copy
# List all images used in the cluster
oc get pods --all-namespaces -o jsonpath='{range .items[*]}{.spec.containers[*].image}{"\n"}{end}' | sort | uniq

# Detailed pod + image mapping per App/namespace
oc get pods -n <namespace> -o wide

# ImageStreams in OpenShift
oc get is --all-namespaces
2. Inspect Images Without Full Pull (Skopeo — Lightweight & Recommended)
Bash
Collapse
Wrap
Run
Copy
# Inspect remote image metadata
skopeo inspect docker://<registry>/<image>:<tag>

# Example for OpenShift internal registry
skopeo inspect --tls-verify=false docker://image-registry.openshift-image-registry.svc:5000/<namespace>/<image>

# Get layers/manifest
skopeo inspect --format '{{json .Layers}}' docker://<image>
3. Generate SBOMs — The Heart of Component Extraction
Syft (Anchore) — Best for comprehensive package cataloging:
Bash
Collapse
Wrap
Run
Copy
# Install (or run via container)
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin

# Generate SBOM
syft <image> -o cyclonedx-json > sbom.cdx.json
syft <image> -o spdx-json > sbom.spdx.json

# For local/tar image
syft docker-archive:image.tar -o table
Trivy (Aqua Security) — Excellent for SBOM + vuln scanning (widely used in OpenShift ecosystems):
Bash
Collapse
Run
Copy
trivy image --format cyclonedx --output sbom.cdx.json <image>
trivy image --format spdx-json --output sbom.spdx.json <image>

# Scan filesystem inside running container (if accessible)
trivy fs /path/to/mounted/root
Other Tools:
• Grype (with Syft): For vulnerability matching on SBOM.
• Docker SBOM plugin (if using Docker Desktop for dev).
Parse SBOM into your model using Python (cyclonedx-python or spdx-tools) or ETL tools like Apache NiFi/Airbyte.
4. Deep Dive Inside Images (If Needed)
Bash
Collapse
Wrap
Run
Copy
# Save image and explore
podman save <image> -o image.tar
tar -xvf image.tar

# Or run a temporary container and inspect
podman run --rm -it <image> /bin/sh -c "rpm -qa || dpkg -l || apk list || pip list || npm list"
Best Practice: Automate via Operators or CronJobs in OpenShift — scan on image push (via Tekton/Build pipelines) and store SBOMs in a central registry or S3-like object store.
Implementation Recommendations
1. Ingestion Pipeline:
• Use OpenShift Pipelines (Tekton) + Trivy/Syft tasks.
• Push SBOMs to a central artifact repo (Quay/Harbor with SBOM support).
• ETL → Load into your App Centric DB (map via labels/annotations on Deployments, e.g., app.kubernetes.io/part-of: my-app).
2. Storage & Querying:
• Core: PostgreSQL with JSONB for SBOM snippets.
• Search: Elasticsearch for component-level queries ("Show all Apps using Log4j 2.14").
• Graph Views: For blast radius — "Which Apps are impacted if we patch this base image?"
3. App Centric Views/UI:
• Dashboard: App → Health (via ITSI) → Images → Component Breakdown → Risks.
• Drill-down: Click App → List of containers → Expanded SBOM tree.
4. Governance:
• Enforce SBOM generation in CI/CD gates.
• Policy as Code (Kyverno/Open Policy Agent) for approved base images.
• Regular re-scans for drift.
Potential Challenges & Mitigations
• Ephemeral Containers: Track via image digests, not tags.
• Multi-Arch Images: Handle manifests properly in Skopeo/Syft.
• Scale: Use incremental updates — only re-process changed images.
• Private Registries: Configure auth with Skopeo/Podman secrets.