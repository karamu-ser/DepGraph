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
        bgcolor="#0b1220",
        font_color="#e5edf8",
        cdn_resources="in_line",
    )
    network.set_options("""
    {
      "edges": {
        "arrows": {"to": {"enabled": true, "scaleFactor": 0.8}},
        "color": {"color": "#64748b", "highlight": "#bfdbfe", "hover": "#93c5fd"},
        "font": {"size": 12, "color": "#cbd5e1", "strokeWidth": 3, "strokeColor": "#0b1220", "align": "middle"},
        "smooth": {"enabled": true, "type": "cubicBezier", "forceDirection": "horizontal", "roundness": 0.35},
        "width": 2
      },
      "nodes": {
        "font": {"face": "Arial", "size": 16, "bold": {"color": "#f8fafc"}},
        "borderWidth": 2,
        "shadow": {"enabled": true, "color": "rgba(0, 0, 0, 0.35)", "size": 8, "x": 0, "y": 3}
      },
      "layout": {
        "improvedLayout": true,
        "hierarchical": {
          "enabled": true,
          "direction": "LR",
          "sortMethod": "directed",
          "levelSeparation": 230,
          "nodeSpacing": 190,
          "treeSpacing": 220,
          "blockShifting": true,
          "edgeMinimization": true,
          "parentCentralization": true
        }
      },
      "physics": {
        "enabled": true,
        "solver": "hierarchicalRepulsion",
        "hierarchicalRepulsion": {"nodeDistance": 180, "centralGravity": 0.1, "springLength": 150, "springConstant": 0.01, "damping": 0.09},
        "stabilization": {"enabled": true, "iterations": 1000, "fit": true}
      }
    }
    """)

    added_nodes: set[str] = set()
    added_edges: set[tuple[str, str, str]] = set()

    def add_node(
        node_id: str,
        label: str,
        color: str,
        border: str,
        shape: str,
        font_color: str = "#f8fafc",
        size: int = 26,
        title: str = "",
    ) -> None:
        """Ajoute une seule fois un nœud identifié par son nom."""
        if node_id not in added_nodes:
            network.add_node(
                node_id,
                label=label,
                title=title or label,
                color={
                    "background": color,
                    "border": border,
                    "highlight": {"background": color, "border": "#ffffff"},
                    "hover": {"background": color, "border": "#ffffff"},
                },
                shape=shape,
                size=size,
                borderWidth=2,
                borderWidthSelected=4,
                font={"color": font_color, "size": 16},
                widthConstraint={"maximum": 210},
                margin=12,
            )
            added_nodes.add(node_id)

    def add_edge(source: str, target: str, label: str, color: str) -> None:
        """Ajoute une relation une seule fois pour éviter un graphe redondant."""
        key = (source, target, label)
        if key not in added_edges:
            network.add_edge(
                source,
                target,
                label=label,
                title=label,
                color={"color": color, "highlight": "#f8fafc", "hover": "#f8fafc"},
                width=2.5,
                font={"size": 11, "color": "#e2e8f0", "strokeWidth": 3, "strokeColor": "#0b1220"},
            )
            added_edges.add(key)

    cve_node_id = f"vulnerability::{cve_id}"
    add_node(
        cve_node_id,
        cve_id,
        "#dc3545",
        "#ff7b86",
        "diamond",
        size=34,
        title=f"Selected vulnerability: {cve_id}",
    )

    unique_paths: list[list[str]] = []
    for item in impacted_apps:
        path = item.get("path") or []
        if path and path not in unique_paths:
            unique_paths.append(path)
        if len(unique_paths) >= 8:
            break

    for path in unique_paths:
        app_name = path[0]
        app_node_id = f"application::{app_name}"
        add_node(
            app_node_id,
            app_name,
            "#2563eb",
            "#60a5fa",
            "box",
            title=f"Application: {app_name}",
        )
        previous_node_id = app_node_id

        for index, name in enumerate(path):
            if index == 0:
                continue
            component_node_id = f"component::{name}"
            add_node(
                component_node_id,
                name,
                "#facc15",
                "#fde047",
                "dot",
                font_color="#172033",
                title=f"Component: {name}",
            )
            add_edge(previous_node_id, component_node_id, "DEPENDS_ON", "#60a5fa")
            previous_node_id = component_node_id

        add_edge(previous_node_id, cve_node_id, "HAS_VULN", "#fb7185")

    output = "/tmp/depgraph_network.html"
    network.save_graph(output)
    with open(output, "r", encoding="utf-8") as file:
        st.components.v1.html(file.read(), height=450, scrolling=False)


def render_legend() -> None:
    """Affiche les types de nœuds et le sens des relations du graphe."""
    st.markdown(
        """
        <div style="display:flex;flex-wrap:wrap;gap:10px 22px;align-items:center;margin:8px 0 14px;padding:12px 16px;border:1px solid #253247;border-radius:10px;background:#111b2b;color:#dbe5f2;font-size:13px;">
          <span><b style="color:#60a5fa;">&#9632;</b>&nbsp; Application</span>
          <span><b style="color:#facc15;">&#9679;</b>&nbsp; Component</span>
          <span><b style="color:#fb7185;">&#9670;</b>&nbsp; Vulnerability</span>
          <span style="color:#94a3b8;">&#8594;&nbsp; DEPENDS_ON</span>
          <span style="color:#94a3b8;">&#8594;&nbsp; HAS_VULN</span>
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

stats = api_get("/stats")
stats_columns = st.columns(5)
with stats_columns[0]:
    st.metric("Applications", stats["applications"])
with stats_columns[1]:
    st.metric("Components", stats["components"])
with stats_columns[2]:
    st.metric("Vulnerabilities", stats["vulnerabilities"])
with stats_columns[3]:
    st.metric("DEPENDS_ON", stats["relationships"]["depends_on"]["total"])
with stats_columns[4]:
    st.metric("HAS_VULN", stats["relationships"]["has_vuln"]["total"])

st.caption(
    "DEPENDS_ON: "
    f"{stats['relationships']['depends_on']['application_to_component']} Application → Component + "
    f"{stats['relationships']['depends_on']['component_to_component']} Component → Component. "
    "HAS_VULN: "
    f"{stats['relationships']['has_vuln']['component_to_vulnerability']} Component → Vulnerability."
)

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
