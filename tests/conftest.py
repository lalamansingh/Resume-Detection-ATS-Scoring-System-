import io
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("RG_EXTRACTION_TIMEOUT_SECONDS", "0")   # in-process for fast tests

STRONG_RESUME = """Priya Sharma
Senior Backend Engineer
priya.sharma@example.com | +91 98765 43210 | linkedin.com/in/priyasharma | github.com/priyasharma

Summary
Senior Backend Engineer with 6 years of experience building scalable Python services, REST APIs and
microservices on AWS. Strong in Django, FastAPI, PostgreSQL, Docker and Kubernetes; mentor to junior engineers.

Experience
Senior Backend Engineer, FinCloud Pvt Ltd — Jan 2021 – Present
• Designed and built 12 FastAPI microservices on AWS (EKS) handling 40M requests/day with 99.95% uptime.
• Reduced PostgreSQL query latency by 65% through indexing and query redesign, saving $18,000 per year.
• Led migration from a Django monolith to Docker + Kubernetes, cutting deployment time from 2 hours to 10 minutes.
• Mentored 5 engineers and collaborated with product stakeholders on quarterly roadmap delivery.
• Automated CI/CD pipelines with GitHub Actions and Terraform, enabling 30 releases per month.

Backend Engineer, ShopKart — Jun 2018 – Dec 2020
• Developed REST APIs in Django serving 2M monthly users.
• Implemented Kafka event streaming for order processing, improving throughput by 3x.
• Optimized Redis caching, lowering p95 response time by 120 ms.
• Built unit testing suites with pytest, raising coverage from 45% to 90%.

Education
Bachelor of Technology (B.Tech) in Computer Science, IIT Delhi — 2014 – 2018

Skills
Python, Django, FastAPI, PostgreSQL, Redis, Docker, Kubernetes, AWS, Terraform, Kafka, GraphQL, REST APIs,
Microservices, CI/CD, Git, Linux, System Design, pytest
"""

BACKEND_JD = """Senior Backend Engineer

About the role
We are hiring a Senior Backend Engineer to own scalable services for our payments platform.

Requirements:
- 5+ years of experience building backend services in Python
- Strong experience with Django or FastAPI, PostgreSQL, Docker, Kubernetes and AWS
- Experience designing REST APIs and microservices
- Bachelor's degree in Computer Science or related field

Nice to have:
- Kafka, Terraform, GraphQL

Responsibilities: own scalable services, mentor engineers, collaborate with product stakeholders on roadmap delivery.
"""


@pytest.fixture
def strong_resume():
    return STRONG_RESUME


@pytest.fixture
def backend_jd():
    return BACKEND_JD


def make_pdf(lines, hidden=None, dark_band_text=None):
    """lines: visible text lines. hidden: list of (mode, text) with mode in
    white|tiny|invisible|offpage. dark_band_text: white text drawn on a dark rectangle (legit design)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    y = h - 60
    if dark_band_text:
        c.setFillColorRGB(0.1, 0.1, 0.3)
        c.rect(0, y - 10, w, 40, fill=1, stroke=0)
        c.setFillColorRGB(1, 1, 1)
        c.setFont("Helvetica-Bold", 16)
        c.drawString(40, y, dark_band_text)
        y -= 50
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 10)
    for line in lines:
        c.drawString(40, y, line)
        y -= 14
        if y < 60:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = h - 60
    for mode, text in hidden or []:
        t = c.beginText()
        if mode == "white":
            c.setFillColorRGB(1, 1, 1)
            t.setFont("Helvetica", 10)
            t.setTextOrigin(40, 40)
        elif mode == "tiny":
            c.setFillColorRGB(0, 0, 0)
            t.setFont("Helvetica", 0.5)
            t.setTextOrigin(40, 30)
        elif mode == "invisible":
            c.setFillColorRGB(0, 0, 0)
            t.setFont("Helvetica", 10)
            t.setTextOrigin(40, 20)
            t.setTextRenderMode(3)
        elif mode == "offpage":
            c.setFillColorRGB(0, 0, 0)
            t.setFont("Helvetica", 10)
            t.setTextOrigin(w + 200, 100)
        t.textLine(text)
        c.drawText(t)
        c.setFillColorRGB(0, 0, 0)
    c.save()
    return buf.getvalue()


def make_docx(paragraphs, hidden=None, white=None, comment=None, keywords_meta=None):
    import docx
    from docx.shared import RGBColor

    d = docx.Document()
    for p in paragraphs:
        d.add_paragraph(p)
    for text in hidden or []:
        r = d.add_paragraph().add_run(text)
        r.font.hidden = True
    for text in white or []:
        r = d.add_paragraph().add_run(text)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    if comment:
        para = d.add_paragraph("Reviewed")
        try:
            d.add_comment(para.runs, text=comment, author="x")
        except Exception:
            pass
    if keywords_meta:
        d.core_properties.keywords = keywords_meta
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()
