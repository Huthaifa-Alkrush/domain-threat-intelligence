import csv
from neo4j import GraphDatabase
import os

driver = GraphDatabase.driver(
    os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
    auth=("neo4j", os.environ.get("NEO4J_PASS", "neo4j"))
)

LABEL_MAP = {"0": "benign", "1": "malicious"}

def setup_constraints(tx):
    tx.run("CREATE CONSTRAINT domain_name IF NOT EXISTS FOR (d:Domain) REQUIRE d.name IS UNIQUE")
    tx.run("CREATE CONSTRAINT infra_id IF NOT EXISTS FOR (i:Infra) REQUIRE i.id IS UNIQUE")

def load_labels(session, path):
    batch = []
    with open(path) as f:
        r = csv.reader(f)
        next(r)
        for row in r:
            if len(row) < 2: continue
            batch.append({"name": row[0], "label": LABEL_MAP.get(row[1], "unknown")})
            if len(batch) >= 5000:
                session.run("UNWIND $rows AS row MERGE (d:Domain {name: row.name}) SET d.label = row.label", rows=batch)
                batch = []
    if batch:
        session.run("UNWIND $rows AS row MERGE (d:Domain {name: row.name}) SET d.label = row.label", rows=batch)

def _flush_edges(session, batch):
    session.run("""
        UNWIND $rows AS row
        MERGE (d:Domain {name: row.domain})
        MERGE (i:Infra {id: row.ival})
        SET i.type = row.itype
        MERGE (d)-[:USES]->(i)
    """, rows=batch)

def load_edges(session, path):
    batch = []; total = 0
    with open(path) as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 3: continue
            src, rel, dst = parts
            if not src.startswith("domain:"): continue
            domain = src.split(":", 1)[1]
            infra_type = dst.split(":", 1)[0]
            batch.append({"domain": domain, "itype": infra_type, "ival": dst})
            if len(batch) >= 5000:
                _flush_edges(session, batch); total += len(batch); batch = []
                print(f"  loaded {total} edges...")
    if batch:
        _flush_edges(session, batch); total += len(batch)
    print(f"  TOTAL edges loaded: {total}")

with driver.session() as session:
    print("Constraints...")
    session.execute_write(setup_constraints)
    print("Labels...")
    load_labels(session, "domain_labels.csv")
    print("Edges...")
    load_edges(session, "infra_edges.tsv")
    n = session.run("MATCH (d:Domain) RETURN count(d) AS c").single()["c"]
    i = session.run("MATCH (i:Infra) RETURN count(i) AS c").single()["c"]
    e = session.run("MATCH ()-[r:USES]->() RETURN count(r) AS c").single()["c"]
    print(f"\nGraph ready: {n} domains, {i} infra nodes, {e} relationships")

driver.close()
