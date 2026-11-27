"""Four fictional candidates (all names, companies and contact details are made up)
and four job descriptions, used to evaluate scoring and attack detection."""

PERSONAS = {
    "backend": {
        "label": "Arjun Mehta – Backend Engineer (5 yrs)",
        "resume": """Arjun Mehta
Backend Engineer
arjun.mehta@example.com | +91 99887 76655 | linkedin.com/in/arjunmehta-dev | github.com/arjun-builds

Summary
Backend Engineer with 5 years of experience designing Python microservices and REST APIs on AWS.
Hands-on with FastAPI, Django, PostgreSQL, Redis, Docker and Kubernetes.

Experience
Backend Engineer, PayLane Technologies — Mar 2022 – Present
• Built 9 FastAPI microservices processing 15M payment events/day on AWS EKS.
• Cut PostgreSQL p95 query time by 58% with partitioning and covering indexes.
• Introduced Docker-based CI/CD with GitHub Actions, reducing release time from 1 day to 25 minutes.
• Mentored 3 junior engineers and led design reviews with product stakeholders.

Software Engineer, CartNest — Jul 2019 – Feb 2022
• Developed Django REST APIs used by 1.2M monthly customers.
• Implemented Redis caching that lowered average response time by 140 ms.
• Wrote pytest suites that raised coverage from 52% to 88%.

Education
Bachelor of Technology (B.Tech) in Computer Science, NIT Trichy — 2015 – 2019

Skills
Python, FastAPI, Django, PostgreSQL, Redis, Docker, Kubernetes, AWS, REST APIs, Microservices, CI/CD, Git, Linux, pytest
""",
    },
    "analyst": {
        "label": "Rahul Verma – Data Analyst (fresher)",
        "resume": """Rahul Verma
Data Analyst
rahul.verma.data@example.com | +91 91234 56780 | linkedin.com/in/rahulverma-analytics

Summary
Data Analyst with internship experience in SQL, Python and Power BI; comfortable turning raw data into dashboards
and recommendations for business teams.

Experience
Data Analyst Intern, RetailIQ Analytics — Jan 2024 – Jun 2024
• Built 6 Power BI dashboards tracking sales across 120 stores, used weekly by regional managers.
• Wrote SQL queries in PostgreSQL to clean 2M+ transaction rows; reduced report preparation time by 40%.
• Performed A/B testing analysis on a pricing experiment that lifted conversion by 3.2%.

Projects
• Customer churn analysis (Python, Pandas, scikit-learn): identified 5 churn drivers with 81% model accuracy.
• Excel automation: VLOOKUP and pivot tables to consolidate 12 monthly reports into one.

Education
Bachelor of Technology (B.Tech) in Information Technology, VIT Vellore — 2020 – 2024

Skills
SQL, PostgreSQL, Python, Pandas, NumPy, Excel, Power BI, Tableau, Statistics, Data Visualization
""",
    },
    "sales": {
        "label": "Sneha Kapoor – Regional Sales Manager",
        "resume": """Sneha Kapoor
Regional Sales Manager
sneha.kapoor@example.com | +91 98100 22334 | linkedin.com/in/snehakapoor-sales

Profile
Regional Sales Manager with 8 years of experience in B2B sales, key account management and team leadership
across North India.

Experience
Regional Sales Manager, BrightPack Industries — Apr 2020 – Present
• Grew regional revenue from ₹18 Cr to ₹41 Cr in 3 years by opening 3 new distributor channels.
• Led a team of 14 sales executives; 11 of 14 exceeded quota in FY24.
• Negotiated multi-year contracts with 6 key accounts worth ₹9 Cr annually.
• Implemented Salesforce CRM pipeline management, improving forecast accuracy by 22%.

Senior Sales Executive, Zenith Office Supplies — Jun 2016 – Mar 2020
• Generated 300+ qualified leads per quarter through cold calling and trade events.
• Ranked #1 of 25 executives in 2018 and 2019.

Education
MBA in Marketing, Symbiosis Institute of Business Management — 2014 – 2016
Bachelor of Commerce (B.Com), Delhi University — 2011 – 2014

Skills
B2B Sales, Key Account Management, Negotiation, Salesforce, CRM, Lead Generation, Team Leadership, Forecasting
""",
    },
    "nurse": {
        "label": "Anita Joseph – Staff Nurse (ICU)",
        "resume": """Anita Joseph
Staff Nurse – ICU
anita.joseph.rn@example.com | +91 94470 11223

Summary
Registered Nurse with 6 years of ICU experience in patient assessment, ventilator care, medication administration and
family counselling.

Experience
Staff Nurse (ICU), Lakeshore Multispeciality Hospital — Aug 2019 – Present
• Care for 3-4 critical patients per shift in a 24-bed ICU, including ventilated and post-cardiac-surgery patients.
• Reduced central-line infections on the unit by 30% by leading a hand-hygiene and bundle-compliance audit.
• Trained 12 new nurses on ICU protocols and electronic medical records.

Staff Nurse, City Care Hospital — Jun 2017 – Jul 2019
• Administered medications and IV therapy for 20+ ward patients per shift.
• Coordinated discharge planning with doctors, dieticians and families.

Education
B.Sc Nursing, Government College of Nursing, Kottayam — 2013 – 2017

Certifications
BLS and ACLS certified; Registered Nurse, Kerala Nursing Council

Skills
Patient assessment, ventilator care, medication administration, IV therapy, infection control, EMR documentation
""",
    },
}

JOBS = {
    "backend": """Backend Engineer
Requirements:
- 4+ years of experience building backend services in Python
- Experience with FastAPI or Django, PostgreSQL, Redis and Docker
- Experience deploying on AWS with Kubernetes and CI/CD pipelines
- Bachelor's degree in Computer Science or related field
Nice to have:
- Kafka, Terraform, GraphQL
Responsibilities: design scalable microservices and REST APIs, mentor engineers, work with product stakeholders.""",
    "analyst": """Data Analyst
Requirements:
- 0-2 years of experience in data analysis
- Strong SQL and Excel skills; Python with Pandas
- Experience building dashboards in Power BI or Tableau
- Knowledge of statistics and A/B testing
- Bachelor's degree in any quantitative field
Nice to have: Google Analytics, Snowflake
Responsibilities: build dashboards, analyse business data, present insights to stakeholders.""",
    "sales": """Regional Sales Manager
Requirements:
- 7+ years of experience in B2B sales with team leadership
- Proven key account management and negotiation skills
- Experience with Salesforce or another CRM, pipeline management and forecasting
- MBA preferred; Bachelor's degree required
Responsibilities: own regional revenue targets, lead and coach a sales team, develop distributor channels,
manage key accounts and lead generation.""",
    "nurse": """Staff Nurse - ICU
Requirements:
- 3+ years of ICU nursing experience
- B.Sc Nursing and active nursing council registration
- BLS and ACLS certification
- Skilled in patient assessment, ventilator care, medication administration and infection control
Responsibilities: provide critical care to ICU patients, document in EMR, coordinate with doctors and families,
support training of new nurses.""",
}
