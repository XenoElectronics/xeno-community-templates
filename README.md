# Xeno Community Templates

Community-maintained Docker Compose (and future Kubernetes) templates for **[Xeno Infra Core](https://github.com/XenoElectronics/Xeno-Infra-Core)**.

## Directory Structure

```text
docker/
  <Category>/
    <app-name>/
      docker-compose.yaml   # Required (standalone port-based compose, no Traefik labels)
      .env.example          # Recommended (ports, secrets, limits, TZ)
      meta.json             # Required (name, category, description, author, tags)
```

## Contribution Rules (PRs to unstable only)

1. **Open Pull Requests against the unstable branch.** Direct PRs to main are blocked by CI; maintainers review and merge unstable -> main after validation.
2. **Never bind reserved host ports:** 80, 81, 443, 9443, 9444 (reserved by Traefik and Xeno Infra Core).
3. **No Traefik labels or traefik_proxy network:** Expose direct host ports instead; users can attach HTTPS subdomains via **External Devices** in Xeno Infra Core.
4. **Security & Resources:** Add restart: unless-stopped, security_opt: [no-new-privileges:true], deploy.resources.limits, local relative ./data/... volumes, and zero hardcoded secrets.
