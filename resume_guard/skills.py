"""Skill taxonomy with aliases -> canonical names.

Alias syntax:
  "text"      case-insensitive literal, matched with token boundaries that
              understand symbols (c++, c#, .net, node.js, ci/cd)
  "=Text"     case-SENSITIVE literal (for ambiguous short words: Go, R, Swift)
  "re:..."    raw case-insensitive regex
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Dict, List, Pattern, Tuple

SKILLS: Dict[str, Dict[str, List[str]]] = {
    "language": {
        "Python": ["python", "python3"],
        "Java": ["re:java(?!\\s*script)"],
        "JavaScript": ["javascript", "js", "ecmascript", "es6"],
        "TypeScript": ["typescript"],
        "C++": ["c++", "cpp"],
        "C#": ["c#", "csharp", "c sharp"],
        "C": ["re:(?<![\\w+#.])c(?=\\s*(?:,|/|\\(|programming|language))", "ansi c"],
        "Go": ["golang", "=Go(?!\\s+to\\b)"],
        "Rust": ["rust"],
        "Ruby": ["ruby"],
        "PHP": ["php"],
        "Swift": ["=Swift", "swiftui"],
        "Kotlin": ["kotlin"],
        "Scala": ["scala"],
        "R": ["re:(?<![\\w&])R(?=\\s*(?:,|/|\\)|programming|studio|language|\\s*$))", "rstudio"],
        "MATLAB": ["matlab"],
        "Perl": ["perl"],
        "Bash/Shell": ["bash", "shell scripting", "shell script", "zsh", "powershell"],
        "SQL": ["sql", "t-sql", "tsql", "pl/sql", "plsql"],
        "HTML": ["html", "html5"],
        "CSS": ["css", "css3", "sass", "scss", "less css"],
        "Dart": ["dart"],
        "Solidity": ["solidity"],
    },
    "framework": {
        "React": ["react", "react.js", "reactjs"],
        "React Native": ["react native"],
        "Angular": ["angular", "angularjs"],
        "Vue": ["vue", "vue.js", "vuejs", "nuxt"],
        "Next.js": ["next.js", "nextjs"],
        "Svelte": ["svelte", "sveltekit"],
        "Node.js": ["node.js", "nodejs"],
        "Express": ["express.js", "expressjs"],
        "NestJS": ["nestjs", "nest.js"],
        "Django": ["django"],
        "Flask": ["flask"],
        "FastAPI": ["fastapi"],
        "Spring": ["spring boot", "springboot", "spring framework", "spring mvc"],
        "Hibernate": ["hibernate"],
        ".NET": [".net", "dotnet", "asp.net", ".net core"],
        "Ruby on Rails": ["rails", "ruby on rails"],
        "Laravel": ["laravel"],
        "Flutter": ["flutter"],
        "Tailwind": ["tailwind", "tailwindcss"],
        "Bootstrap": ["bootstrap"],
        "jQuery": ["jquery"],
        "Redux": ["redux"],
        "GraphQL": ["graphql", "apollo graphql"],
        "gRPC": ["grpc"],
        "Kafka": ["kafka", "apache kafka"],
        "RabbitMQ": ["rabbitmq"],
        "Celery": ["celery"],
    },
    "data": {
        "PostgreSQL": ["postgresql", "postgres", "psql"],
        "MySQL": ["mysql", "mariadb"],
        "SQL Server": ["sql server", "mssql", "ms sql"],
        "Oracle DB": ["oracle database", "oracle db", "re:oracle(?=\\s*(?:,|/|\\d|sql|11g|12c|19c))"],
        "SQLite": ["sqlite"],
        "MongoDB": ["mongodb", "mongo"],
        "Redis": ["redis"],
        "Cassandra": ["cassandra"],
        "DynamoDB": ["dynamodb"],
        "Elasticsearch": ["elasticsearch", "elastic search", "opensearch", "elk"],
        "Snowflake": ["snowflake"],
        "BigQuery": ["bigquery", "big query"],
        "Redshift": ["redshift"],
        "Databricks": ["databricks"],
        "Spark": ["spark", "pyspark", "apache spark"],
        "Hadoop": ["hadoop", "hdfs", "hive"],
        "Airflow": ["airflow", "apache airflow"],
        "dbt": ["dbt"],
        "ETL": ["etl", "elt", "data pipelines", "data pipeline"],
        "Data Warehousing": ["data warehouse", "data warehousing"],
        "Data Modeling": ["data modeling", "data modelling"],
        "Pandas": ["pandas"],
        "NumPy": ["numpy"],
        "Excel": ["excel", "ms excel", "microsoft excel", "vlookup", "pivot tables", "pivot table"],
        "Power BI": ["power bi", "powerbi"],
        "Tableau": ["tableau"],
        "Looker": ["looker"],
        "Data Analysis": ["data analysis", "data analytics", "analytics"],
        "Statistics": ["statistics", "statistical analysis", "hypothesis testing", "a/b testing"],
        "Data Visualization": ["data visualization", "data visualisation", "dashboards", "dashboarding"],
    },
    "ml_ai": {
        "Machine Learning": ["machine learning", "ml"],
        "Deep Learning": ["deep learning", "neural networks", "neural network"],
        "NLP": ["nlp", "natural language processing"],
        "Computer Vision": ["computer vision", "opencv", "image processing"],
        "Generative AI": ["generative ai", "genai", "gen ai", "llm", "llms", "large language models", "large language model"],
        "RAG": ["rag", "retrieval augmented generation", "retrieval-augmented generation"],
        "Prompt Engineering": ["prompt engineering"],
        "LangChain": ["langchain", "llamaindex"],
        "Artificial Intelligence": ["artificial intelligence", "re:(?<![\\w.])ai(?![\\w.])"],
        "PyTorch": ["pytorch", "torch"],
        "TensorFlow": ["tensorflow", "keras"],
        "scikit-learn": ["scikit-learn", "sklearn", "scikit learn"],
        "Hugging Face": ["hugging face", "huggingface", "transformers library"],
        "MLOps": ["mlops", "mlflow", "kubeflow", "sagemaker"],
        "XGBoost": ["xgboost", "lightgbm", "catboost"],
    },
    "cloud_devops": {
        "AWS": ["aws", "amazon web services", "ec2", "s3", "lambda", "cloudformation"],
        "Azure": ["azure", "microsoft azure"],
        "GCP": ["gcp", "google cloud", "google cloud platform"],
        "Docker": ["docker", "containerization", "containers"],
        "Kubernetes": ["kubernetes", "k8s", "eks", "aks", "gke", "helm"],
        "Terraform": ["terraform", "infrastructure as code", "iac"],
        "Ansible": ["ansible"],
        "CI/CD": ["ci/cd", "cicd", "ci cd", "continuous integration", "continuous delivery", "continuous deployment"],
        "Jenkins": ["jenkins"],
        "GitHub Actions": ["github actions"],
        "GitLab CI": ["gitlab ci", "gitlab"],
        "Git": ["git", "github", "bitbucket", "version control"],
        "Linux": ["linux", "unix", "ubuntu", "centos", "rhel"],
        "DevOps": ["devops"],
        "SRE": ["sre", "site reliability"],
        "Monitoring": ["prometheus", "grafana", "datadog", "new relic", "splunk", "observability", "monitoring"],
        "Nginx": ["nginx", "apache http"],
        "Serverless": ["serverless"],
        "Networking": ["tcp/ip", "dns", "networking", "load balancing", "vpn"],
    },
    "engineering": {
        "REST APIs": ["restful", "rest api", "rest apis", "restful apis", "api development", "apis"],
        "Microservices": ["microservices", "micro-services", "microservice"],
        "System Design": ["system design", "software architecture", "scalable systems", "distributed systems"],
        "OOP": ["oop", "object-oriented", "object oriented"],
        "Data Structures & Algorithms": ["data structures", "algorithms", "dsa"],
        "Unit Testing": ["unit testing", "unit tests", "pytest", "junit", "jest", "mocha", "tdd", "test-driven"],
        "Test Automation": ["selenium", "cypress", "playwright", "test automation", "automation testing"],
        "QA": ["qa", "quality assurance", "manual testing"],
        "Security": ["cybersecurity", "cyber security", "owasp", "penetration testing", "application security", "information security"],
        "Mobile Development": ["android", "ios", "mobile development"],
        "Frontend": ["frontend", "front-end", "front end"],
        "Backend": ["backend", "back-end", "back end"],
        "Full Stack": ["full stack", "full-stack", "fullstack"],
        "Embedded": ["embedded systems", "embedded c", "firmware", "rtos"],
        "Blockchain": ["blockchain", "web3", "smart contracts"],
        "Figma": ["figma"],
        "UI/UX": ["ui/ux", "ux design", "ui design", "user experience", "user interface design", "wireframing", "prototyping"],
    },
    "business": {
        "Project Management": ["project management", "pmp", "program management"],
        "Product Management": ["product management", "product roadmap", "roadmapping", "product strategy"],
        "Agile": ["agile", "agile methodology"],
        "Scrum": ["scrum", "scrum master", "sprint planning"],
        "Kanban": ["kanban"],
        "JIRA": ["jira", "confluence"],
        "Stakeholder Management": ["stakeholder management", "stakeholder communication", "stakeholders"],
        "Requirements Gathering": ["requirements gathering", "business requirements", "brd", "user stories"],
        "Business Analysis": ["business analysis", "business analyst"],
        "Salesforce": ["salesforce", "sfdc"],
        "CRM": ["crm", "hubspot", "zoho crm"],
        "SAP": ["sap", "sap erp", "s/4hana"],
        "ERP": ["erp"],
        "Sales": ["sales", "b2b sales", "inside sales", "lead generation", "business development", "cold calling", "pipeline management"],
        "Account Management": ["account management", "key account", "client relationship", "customer success"],
        "Marketing": ["marketing", "digital marketing", "brand management", "campaign management"],
        "SEO": ["seo", "search engine optimization", "sem", "google ads", "ppc"],
        "Social Media": ["social media", "social media marketing", "content marketing"],
        "Content Writing": ["content writing", "copywriting", "technical writing", "content creation"],
        "Google Analytics": ["google analytics", "ga4"],
        "Accounting": ["accounting", "bookkeeping", "tally", "quickbooks", "gaap", "ifrs", "accounts payable", "accounts receivable"],
        "Financial Analysis": ["financial analysis", "financial modeling", "financial modelling", "valuation", "fp&a", "forecasting", "budgeting"],
        "Taxation": ["taxation", "gst", "income tax", "tax compliance"],
        "Auditing": ["audit", "auditing", "internal audit", "statutory audit"],
        "Recruitment": ["recruitment", "talent acquisition", "sourcing", "recruiting"],
        "HR Operations": ["hr operations", "onboarding", "payroll", "employee relations", "hrms", "performance management"],
        "Supply Chain": ["supply chain", "logistics", "procurement", "inventory management", "vendor management"],
        "Operations": ["operations management", "process improvement", "six sigma", "lean manufacturing", "kaizen"],
        "Customer Service": ["customer service", "customer support", "client service"],
        "Negotiation": ["negotiation", "negotiating"],
    },
    "soft": {
        "Communication": ["communication", "communication skills", "verbal and written", "written communication"],
        "Leadership": ["leadership", "team lead", "team leadership", "led a team", "mentoring", "mentored"],
        "Teamwork": ["teamwork", "team player", "collaboration", "cross-functional", "cross functional"],
        "Problem Solving": ["problem solving", "problem-solving", "analytical skills", "critical thinking"],
        "Time Management": ["time management", "prioritization", "multitasking"],
        "Presentation": ["presentation skills", "public speaking", "presentations"],
    },
}


def _alias_to_regex(alias: str) -> Tuple[str, int]:
    if alias.startswith("re:"):
        return alias[3:], re.IGNORECASE
    if alias.startswith("="):
        body = alias[1:]
        # allow an inline lookahead suffix in case-sensitive aliases
        m = re.match(r"^([^(]+)(\(.*\))?$", body)
        lit, tail = (m.group(1), m.group(2) or "") if m else (body, "")
        return r"(?<![\w+#.])" + re.escape(lit) + r"(?![\w+#])" + tail, 0
    lit = re.escape(alias).replace(r"\ ", r"[\s\-]+")
    return r"(?<![\w+#])" + lit + r"(?![\w+#]|\.\w)", re.IGNORECASE


@lru_cache(maxsize=1)
def compiled_skills() -> List[Tuple[str, str, List[Pattern]]]:
    out = []
    for category, skills in SKILLS.items():
        for canonical, aliases in skills.items():
            pats = []
            for a in aliases:
                p, flags = _alias_to_regex(a)
                pats.append(re.compile(p, flags))
            out.append((canonical, category, pats))
    return out


def find_skills(text: str) -> Dict[str, int]:
    """Return {canonical_skill: occurrence_count} found in text."""
    found: Dict[str, int] = {}
    if not text:
        return found
    for canonical, _cat, pats in compiled_skills():
        n = 0
        for p in pats:
            n += len(p.findall(text))
        if n:
            found[canonical] = n
    return found


def skill_category(canonical: str) -> str:
    for c, cat, _ in compiled_skills():
        if c == canonical:
            return cat
    return "other"
