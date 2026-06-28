from neo4j import GraphDatabase
import os

_driver = GraphDatabase.driver(
    os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
    auth=("neo4j", os.environ.get("NEO4J_PASS", "neo4j"))
)

def get_campaign(domain: str, max_neighbors: int = 50) -> dict:
    """Given a domain, find other domains sharing its infrastructure."""
    domain = domain.strip().lower()
    result = {
        "domain": domain,
        "in_graph": False,
        "shared_infrastructure": [],
        "campaign_size": 0,
        "neighbors": [],
    }
    with _driver.session() as s:
        # is this domain in our graph?
        exists = s.run("MATCH (d:Domain {name:$n}) RETURN d.label AS label", n=domain).single()
        if exists is None:
            return result
        result["in_graph"] = True
        result["label"] = exists["label"]

        # what infrastructure does it use?
        infra = s.run("""
            MATCH (d:Domain {name:$n})-[:USES]->(i:Infra)
            RETURN i.id AS id, i.type AS type
        """, n=domain).data()
        result["shared_infrastructure"] = infra

        # find neighbor domains sharing ANY of that infrastructure, with threat breakdown
        neighbors = s.run("""
            MATCH (d:Domain {name:$n})-[:USES]->(i:Infra)<-[:USES]-(other:Domain)
            WHERE other.name <> $n
            WITH other, collect(DISTINCT i.id) AS via, count(DISTINCT i) AS shared_count
            RETURN other.name AS domain, other.label AS label, via, shared_count
            ORDER BY shared_count DESC
            LIMIT $lim
        """, n=domain, lim=max_neighbors).data()
        result["neighbors"] = neighbors

        # total campaign size (how many domains share infrastructure with this one)
        total = s.run("""
            MATCH (d:Domain {name:$n})-[:USES]->(i:Infra)<-[:USES]-(other:Domain)
            WHERE other.name <> $n
            RETURN count(DISTINCT other) AS c
        """, n=domain).single()["c"]
        result["campaign_size"] = total

        # how many of the neighbors are malicious?
        mal = sum(1 for nb in neighbors if nb.get("label") == "malicious")
        result["neighbors_malicious"] = mal
        result["neighbors_shown"] = len(neighbors)
    return result

if __name__ == "__main__":
    import sys, json
    # pick a domain we KNOW is in the graph (from the weeblysite campaign)
    domain = sys.argv[1] if len(sys.argv) > 1 else "nxxzvvv.weeblysite.com"
    print(f"Campaign lookup for: {domain}\n")
    r = get_campaign(domain)
    print(f"In graph:        {r['in_graph']}")
    if r['in_graph']:
        print(f"Label:           {r.get('label')}")
        print(f"Campaign size:   {r['campaign_size']} domains share its infrastructure")
        print(f"Shown:           {r['neighbors_shown']} (of which {r.get('neighbors_malicious',0)} malicious)")
        print(f"\nShared infrastructure:")
        for inf in r['shared_infrastructure']:
            print(f"  {inf['type']}: {inf['id']}")
        print(f"\nTop campaign neighbors:")
        for nb in r['neighbors'][:10]:
            print(f"  [{nb['label']:9s}] {nb['domain']}  (shares {nb['shared_count']})")
