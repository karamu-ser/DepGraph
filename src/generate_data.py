
import json
import random
from pathlib import Path

# Pour obtenir les mêmes données à chaque exécution
random.seed(42)

# 1. Génération de 100 composants logiciels
components = []

for i in range(1, 101):
    components.append({
        "id": f"LIB{i:03d}",
        "name": f"library_{i}",
        "version": f"{random.randint(1, 5)}.{random.randint(0, 9)}.{random.randint(0, 9)}"
    })

# 2. Génération de quelques applications
applications = []

for i in range(1, 11):
    applications.append({
        "id": f"APP{i:03d}",
        "name": f"application_{i}"
    })

# 3. Génération de 250 dépendances

dependencies = []

# 150 dépendances directes : Application -> Component
for app in applications:
    selected_components = random.sample(components, 15)

    for comp in selected_components:
        dependencies.append({
            "source_id": app["id"],
            "target_id": comp["id"],
            "source_type": "Application",
            "target_type": "Component"
        })

# 100 dépendances indirectes : Component -> Component
for i in range(99):
    source = components[i]
    target = components[i + 1]

    dependencies.append({
        "source_id": source["id"],
        "target_id": target["id"],
        "source_type": "Component",
        "target_type": "Component"
    })
    # Ajouter une relation supplémentaire
dependencies.append({
    "source_id": components[0]["id"],
    "target_id": components[2]["id"],
    "source_type": "Component",
    "target_type": "Component"
})

# 4. Génération de 5 vulnérabilités
vulnerabilities = []

for i in range(1, 6):
    vulnerabilities.append({
        "id": f"CVE-2026-{1000 + i}",
        "description": f"Vulnerability number {i}",
        "severity": random.choice(
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        )
    })

# 5. Association des composants aux vulnérabilités
has_vuln = []

for cve in vulnerabilities:
    affected_libs = random.sample(components, 10)

    for lib in affected_libs:
        has_vuln.append({
            "lib_id": lib["id"],
            "cve_id": cve["id"]
        })
# 6. Regroupement des données
data = {
    "applications": applications,
    "components": components,
    "dependencies": dependencies,
    "vulnerabilities": vulnerabilities,
    "has_vuln": has_vuln
}

# 7. Sauvegarde dans un fichier JSON
output_path = Path(__file__).resolve().parent.parent / "data" / "data.json"

with open(output_path, "w", encoding="utf-8") as file:
    json.dump(data, file, indent=4, ensure_ascii=False)

# 8. Affichage des résultats
print("Generation terminee avec succes !")
print("Applications :", len(applications))
print("Composants :", len(components))
print("Dependances :", len(dependencies))
print("Vulnerabilites :", len(vulnerabilities))
print("Relations HAS_VULN :", len(has_vuln))
print("Fichier cree :", output_path)
