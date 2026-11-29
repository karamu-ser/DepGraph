"""Interface Streamlit française pour consulter DepGraph via l'API FastAPI."""

import os
from pathlib import Path
from urllib.parse import quote

import requests
import streamlit as st

try:
    from pyvis.network import Network
except ImportError:
    Network = None


API_URL = os.getenv("API_URL", "http://localhost:8000").rstrip("/")


def load_env_file() -> None:
    """Charge les variables simples du fichier .env avant l'interface."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_env_file()
API_URL = os.getenv("API_URL", "http://localhost:8000").rstrip("/")


def api_get(path: str) -> dict:
    """Appelle l'API sur un chemin donné et affiche une erreur lisible si elle est inaccessible."""
    try:
        response = requests.get(f"{API_URL}{path}", timeout=5)
    except requests.RequestException as exc:
        st.error(
            f"API FastAPI indisponible sur {API_URL}. "
            "Vérifiez qu'elle est démarrée avec `make api`."
        )
        st.caption(str(exc))
        st.stop()
    if not response.ok:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        st.error(f"Erreur API ({response.status_code}) : {detail}")
        st.stop()
    return response.json()


def draw_graph(cve_id: str, impacted_apps: list[dict]) -> None:
    """Dessine au maximum huit chemins utiles avec des couleurs Application, Component et Vulnerability."""
    if Network is None:
        st.warning("La visualisation pyvis n'est pas disponible.")
        return
    if not impacted_apps:
        st.info("Aucun chemin à représenter.")
        return

    network = Network(
        height="430px",
        width="100%",
        directed=True,
        bgcolor="#ffffff",
        font_color="#202124",
    )
    network.toggle_physics(True)
    network.set_options("""
    {
      "edges": {
        "arrows": {"to": {"enabled": true, "scaleFactor": 0.6}},
        "color": {"color": "#9aa0a6"},
        "font": {"size": 11, "color": "#455a64", "align": "middle"}
      },
      "nodes": {"font": {"size": 13}},
      "physics": {
        "barnesHut": {"gravitationalConstant": -2200, "springLength": 150},
        "minVelocity": 0.75
      }
    }
    """)

    added_nodes: set[str] = set()
    added_edges: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, label: str, color: str, shape: str) -> None:
        """Ajoute une seule fois un nœud identifié par son nom."""
        if node_id not in added_nodes:
            network.add_node(node_id, label=label, title=label, color=color, shape=shape)
            added_nodes.add(node_id)

    def add_edge(source: str, target: str, label: str) -> None:
        """Ajoute une relation une seule fois pour éviter un graphe redondant."""
        key = (source, target, label)
        if key not in added_edges:
            network.add_edge(source, target, label=label)
            added_edges.add(key)

    add_node(cve_id, cve_id, "#d32f2f", "diamond")

    unique_paths: list[list[str]] = []
    for item in impacted_apps:
        path = item.get("path") or []
        if path and path not in unique_paths:
            unique_paths.append(path)
        if len(unique_paths) >= 8:
            break

    for path in unique_paths:
        app_name = path[0]
        add_node(app_name, app_name, "#1976d2", "box")
        previous = app_name

        for index, name in enumerate(path):
            if index == 0:
                continue
            if index == len(path) - 1:
                add_node(name, name, "#edb100", "ellipse")
            else:
                add_node(name, name, "#edb100", "ellipse")
            add_edge(previous, name, "DEPENDS_ON")
            previous = name

        vulnerable_component = path[-1]
        add_edge(vulnerable_component, cve_id, "HAS_VULN")

    output = "/tmp/depgraph_network.html"
    network.save_graph(output)
    with open(output, "r", encoding="utf-8") as file:
        st.components.v1.html(file.read(), height=450, scrolling=False)


def render_legend() -> None:
    """Affiche une légende compacte indiquant les trois couleurs du graphe."""
    st.markdown(
        """
        <div style="display:flex;gap:18px;align-items:center;margin:8px 0 12px 0;">
          <span><b style="color:#1976d2;">&#9632;</b> Application</span>
          <span><b style="color:#edb100;">&#9679;</b> Component</span>
          <span><b style="color:#d32f2f;">&#9670;</b> Vulnerability</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


st.set_page_config(page_title="DepGraph", page_icon=":shield:", layout="wide")
st.title("DepGraph")
st.markdown(
    "Analysez une vulnérabilité et visualisez les applications qui en dépendent."
)
api_get("/health")
st.caption("API FastAPI et Neo4j accessibles")

vulns_data = api_get("/vulns")
vulnerabilities = vulns_data["vulnerabilities"]

if not vulnerabilities:
    st.info("Aucune vulnérabilité n'a été trouvée dans Neo4j.")
    st.stop()

cve_labels = [
    f"{item['cve_id']} — {item.get('severity') or 'sévérité inconnue'}"
    for item in vulnerabilities
]
st.caption("Choisissez une CVE dans la liste. Les résultats correspondent aux chemins enregistrés dans Neo4j.")
cve_id = st.selectbox(
    "CVE",
    options=[item["cve_id"] for item in vulnerabilities],
    format_func=lambda value: next(
        (label for item, label in zip(vulnerabilities, cve_labels) if item["cve_id"] == value),
        value,
    ),
)

impact = api_get(f"/vuln/{quote(cve_id, safe='')}/impact")

col1, col2 = st.columns(2)
with col1:
    st.metric("Sévérité", impact.get("severity") or "Inconnue")
with col2:
    st.metric("Applications impactées", impact["impacted_apps_count"])

if impact["impacted_apps"]:
    st.caption(
        "Dans le graphe, lisez les flèches dans le sens des dépendances : "
        "Application → Component → Vulnerability."
    )
    render_legend()
    draw_graph(cve_id, impact["impacted_apps"])
else:
    st.info("Cette vulnérabilité n'est liée à aucune application dans les données actuelles.")
