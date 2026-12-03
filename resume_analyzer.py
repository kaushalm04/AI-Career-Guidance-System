"""Transparent, local, rule-based resume review; no external AI calls."""
import io
import zipfile
import re
from docx import Document
from pypdf import PdfReader
from career_engine import CAREERS, SKILL_ALTERNATIVES

MAX_PAGES = 12
MAX_CHARACTERS = 100_000
MAX_JD_CHARACTERS = 12000

ALIASES = {
    'C#': ['C#', 'C Sharp'], 'ASP.NET Core': ['ASP.NET Core', 'ASP NET Core'],
    'NLP': ['NLP', 'Natural Language Processing'], 'ETL': ['ETL', 'Extract Transform Load'],
    'IAM': ['IAM', 'Identity and Access Management'], 'Apache Spark': ['Apache Spark', 'PySpark'],
    'OOP': ['OOP', 'Object Oriented Programming', 'Object-Oriented Programming'],
    'Responsive Design': ['Responsive Design', 'Responsive Web Design'],
    'HTML/CSS': ['HTML', 'CSS'], 'REST APIs': ['REST API', 'REST APIs', 'RESTful API'],
    'Data Structures': ['Data Structures', 'DSA'], 'CI/CD': ['CI/CD', 'Continuous Integration'],
    'AWS': ['Amazon Web Services', 'AWS'], 'SQL': ['SQL'],
    'Git': ['Git', 'GitHub'], 'Problem Solving': ['Problem Solving'],
    'Security Fundamentals': ['Cybersecurity', 'Information Security'],
    'Test Cases': ['Test Cases', 'Test Case'], 'Bug Reporting': ['Bug Reporting', 'Bug Reports'],
    'Model Evaluation': ['Model Evaluation', 'Cross Validation', 'Cross-Validation'],
    'App State': ['State Management'], 'Database Design': ['Database Design', 'Database Modeling'],
    'MySQL': ['MySQL'], 'JavaScript': ['JavaScript'],
}
SECTION_PATTERNS = {
    'Education': r'(?im)^\s*(?:education|academic qualifications|academics)\s*[:\-]?\s*$',
    'Skills': r'(?im)^\s*(?:technical skills|skills|technologies|core competencies)\s*[:\-]?\s*$',
    'Projects': r'(?im)^\s*(?:projects|academic projects|personal projects|portfolio)\s*[:\-]?\s*$',
    'Experience': r'(?im)^\s*(?:work experience|professional experience|experience|internships?|employment history)\s*[:\-]?\s*$',
}
# Section labels may share a line with content; keep matching conservative but useful.
SECTION_INLINE = {
    'Education': r'(?im)^\s*(?:education|academic qualifications)\s*:',
    'Skills': r'(?im)^\s*(?:skills|technical skills)\s*:',
    'Projects': r'(?im)^\s*projects\s*:',
    'Experience': r'(?im)^\s*(?:experience|internships?)\s*:',
}
ACTION_WORDS = ('built', 'developed', 'implemented', 'designed', 'created', 'automated',
                'improved', 'optimized', 'tested', 'deployed', 'analyzed', 'led')


def extract_resume_text(file_bytes, extension):
    try:
        if extension == '.pdf':
            if not file_bytes.startswith(b'%PDF-'):
                raise ValueError('Invalid PDF file content.')
            reader = PdfReader(io.BytesIO(file_bytes), strict=False)
            if reader.is_encrypted:
                raise ValueError('Password-protected PDFs are not supported.')
            if not 1 <= len(reader.pages) <= MAX_PAGES:
                raise ValueError(f'PDF must contain 1–{MAX_PAGES} pages.')
            text = '\n'.join((page.extract_text() or '') for page in reader.pages)
        elif extension == '.docx':
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as archive:
                entries = archive.infolist()
                if len(entries) > 1000 or sum(e.file_size for e in entries) > 25 * 1024 * 1024:
                    raise ValueError('DOCX archive exceeds safe processing limits.')
                if not {'[Content_Types].xml', 'word/document.xml'}.issubset(archive.namelist()):
                    raise ValueError('Invalid DOCX file content.')
                if any(e.flag_bits & 1 for e in entries):
                    raise ValueError('Encrypted DOCX files are not supported.')
            doc = Document(io.BytesIO(file_bytes))
            paragraphs = [p.text for p in doc.paragraphs]
            for table in doc.tables:
                for row in table.rows:
                    paragraphs.append(' '.join(cell.text for cell in row.cells))
            text = '\n'.join(paragraphs)
        else:
            raise ValueError('Upload a PDF or DOCX file.')
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError('Cannot read this document. Upload a valid PDF or DOCX.') from exc
    text = text[:MAX_CHARACTERS].strip()
    if len(text) < 50:
        raise ValueError('Not enough readable text. Scanned/image-only PDFs need OCR.')
    return text


def contains_term(text, term):
    return bool(re.search(r'(?<![\w])' + re.escape(term) + r'(?![\w])', text, re.I))


def skill_found(text, required):
    choices = SKILL_ALTERNATIVES.get(required, (required,))
    for choice in choices:
        if ' or ' in choice.casefold():
            continue
        for alias in [choice, *ALIASES.get(choice, [])]:
            if contains_term(text, alias):
                return True
    return False


def _percent(found, total):
    return round(100 * found / total) if total else 0


def _section_flags(text):
    return {name: bool(re.search(pattern, text) or re.search(SECTION_INLINE[name], text))
            for name, pattern in SECTION_PATTERNS.items()}


def _section_content(text, name):
    """Best-effort extraction of content following a heading, not a semantic parser."""
    lines = text.splitlines()
    heading = re.compile(SECTION_PATTERNS[name])
    inline = re.compile(SECTION_INLINE[name])
    all_headings = [re.compile(p) for p in SECTION_PATTERNS.values()]
    for index, line in enumerate(lines):
        if heading.search(line) or inline.search(line):
            collected = []
            for next_line in lines[index + 1:index + 18]:
                if any(h.search(next_line) for h in all_headings):
                    break
                collected.append(next_line)
            return '\n'.join(collected).strip()
    return ''


def _jd_match(text, job_description):
    if not job_description.strip():
        return None
    # Only compare known technical skill labels; do not invent NLP understanding.
    skill_catalog = sorted(
        ({s for c in CAREERS for s in c['skills'] if ' or ' not in s.casefold()}
         | {alt for alternatives in SKILL_ALTERNATIVES.values() for alt in alternatives
            if ' or ' not in alt.casefold()}), key=str.casefold)
    mentioned = [s for s in skill_catalog if skill_found(job_description, s)]
    matched = [s for s in mentioned if skill_found(text, s)]
    missing = [s for s in mentioned if s not in matched]
    return {
        'score': _percent(len(matched), len(mentioned)) if mentioned else None,
        'detected_requirements': mentioned,
        'matched_requirements': matched,
        'missing_requirements': missing,
        'note': ('No supported skill keywords detected in the job description. '
                 'Try a JD with explicit technical requirements.') if not mentioned else
                'Matches only detected technical keywords, not all job requirements.'
    }


def analyze_resume(text, career, job_description=''):
    """Return serializable report, compatible with existing result_json and score columns."""
    required = career['skills']
    matched = [s for s in required if skill_found(text, s)]
    missing = [s for s in required if s not in matched]
    sections = _section_flags(text)
    present = [name for name, found in sections.items() if found]
    absent = [name for name, found in sections.items() if not found]
    skill_pct = _percent(len(matched), len(required))
    project_text = _section_content(text, 'Projects')
    experience_text = _section_content(text, 'Experience')
    education_text = _section_content(text, 'Education')
    # Heuristics are explicitly based on visible evidence, not validated experience.
    project_score = (35 if sections['Projects'] else 0) + (35 if len(project_text) >= 100 else 0) + (30 if re.search(r'\b(?:built|developed|implemented|deployed|designed|created)\b', project_text, re.I) else 0)
    experience_score = (40 if sections['Experience'] else 0) + (35 if len(experience_text) >= 100 else 0) + (25 if re.search(r'\b(?:worked|developed|managed|tested|analyzed|interned|implemented)\b', experience_text, re.I) else 0)
    education_score = (50 if sections['Education'] else 0) + (50 if re.search(r'\b(?:bsc|b\.sc|bca|mca|btech|b\.tech|degree|bachelor|master|university|college|diploma)\b', education_text or text, re.I) else 0)
    structure_score = _percent(len(present), len(sections))
    weights = {'Skills': 40, 'Projects': 20, 'Experience': 15, 'Education': 15, 'Structure': 10}
    categories = {
        'Skills': skill_pct, 'Projects': project_score,
        'Experience': experience_score, 'Education': education_score,
        'Structure': structure_score
    }
    score = round(sum(categories[key] * weight / 100 for key, weight in weights.items()))
    jd = _jd_match(text, job_description[:MAX_JD_CHARACTERS])
    suggestions = []
    if missing:
        suggestions.append('If you genuinely know these skills, demonstrate them in projects or experience: ' + ', '.join(missing[:5]) + '.')
    if not sections['Projects']:
        suggestions.append('Add a Projects section with 1–2 relevant projects you actually completed.')
    elif project_score < 70:
        suggestions.append('For each project, explain your contribution, technology used, and actual outcome.')
    if not sections['Experience']:
        suggestions.append('If you have internships or employment, add an Experience section. Otherwise highlight academic projects instead.')
    elif experience_score < 75:
        suggestions.append('Add specific responsibilities and outcomes to experience bullets.')
    if not sections['Education']:
        suggestions.append('Add a clearly labeled Education section with your actual qualification.')
    if not sections['Skills']:
        suggestions.append('Add a clearly labeled Technical Skills section with skills you can explain in an interview.')
    if jd and jd['missing_requirements']:
        suggestions.append('For this job description, check these missing skill mentions: ' + ', '.join(jd['missing_requirements'][:5]) + '. Only add skills you actually possess.')
    if not re.search(r'\b(?:' + '|'.join(ACTION_WORDS) + r')\b', text, re.I):
        suggestions.append('Use clear action verbs such as Built, Developed, Tested, or Improved where accurate.')
    if not re.search(r'\b\d+(?:\.\d+)?\s*(?:%|users|records|hours|days|ms|projects|requests)\b', text, re.I):
        suggestions.append('Include measurable results only where you can verify the numbers; do not invent metrics.')
    suggestions.append('Use readable headings and tailor relevant evidence to the role; a score is not a hiring prediction.')
    examples = [
        {'weak': 'Worked on a college project.', 'strong': 'Developed [actual project name] using [tools used] to [real outcome].'},
        {'weak': 'Responsible for testing.', 'strong': 'Tested [feature] using [method] and documented [verified result].'},
    ]
    return {
        'career_title': career['title'], 'score': score, 'skill_coverage': skill_pct,
        'matched_skills': matched, 'missing_skills': missing,
        'present_sections': present, 'missing_sections': absent,
        'suggestions': suggestions, 'word_count': len(re.findall(r'\b\S+\b', text)),
        'category_scores': categories, 'category_weights': weights,
        'jd_match': jd, 'bullet_examples': examples,
        'scoring_version': '2.0',
    }
