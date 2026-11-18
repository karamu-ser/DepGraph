
// ==========================================
// 1. Dépendances indirectes
// ==========================================

MATCH path = (a:Application)-[:DEPENDS_ON*2..]->(c:Component)
RETURN
    a.name AS Application,
    [node IN nodes(path) | node.name] AS Dependency_Path
LIMIT 20;


// ==========================================
// 2. Applications impactées par les vulnérabilités
// ==========================================

MATCH (a:Application)-[:DEPENDS_ON*1..]->(c:Component)-[:HAS_VULN]->(v:Vulnerability)
RETURN DISTINCT
    a.name AS Application,
    c.name AS Vulnerable_Component,
    v.id AS Vulnerability,
    v.severity AS Severity
ORDER BY Severity;


// ==========================================
// 3. Chemins de dépendance vers les vulnérabilités
// ==========================================

MATCH path = (a:Application)-[:DEPENDS_ON*2..]->(c:Component)-[:HAS_VULN]->(v:Vulnerability)
RETURN
    a.name AS Application,
    [node IN nodes(path) | coalesce(node.name, node.id)] AS Dependency_Path,
    v.id AS Vulnerability,
    v.severity AS Severity
LIMIT 10;
