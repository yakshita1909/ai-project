import ast
import os
import re
import unittest

from core.models import EvidenceCategory, EvidenceItem, PARSER_VERSION


class TestEvidenceContract(unittest.TestCase):
    def setUp(self):
        self.project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    def test_all_codebase_evidence_categories_are_in_enum(self):
        """Verify that every EvidenceItem instantiated across codebase uses a category in EvidenceCategory."""
        valid_enum_names = set(EvidenceCategory.__members__.keys())
        valid_enum_values = {e.value for e in EvidenceCategory}

        target_dirs = ["core", "agents", "consensus", "backend"]
        found_categories = set()

        for d in target_dirs:
            dir_path = os.path.join(self.project_root, d)
            if not os.path.isdir(dir_path):
                continue
            for root, _, files in os.walk(dir_path):
                for f in files:
                    if not f.endswith(".py"):
                        continue
                    file_path = os.path.join(root, f)
                    with open(file_path, "r", encoding="utf-8") as py_file:
                        try:
                            tree = ast.parse(py_file.read(), filename=file_path)
                        except Exception as e:
                            self.fail(f"Failed to parse {file_path}: {e}")

                    for node in ast.walk(tree):
                        if isinstance(node, ast.Call):
                            func_name = ""
                            if isinstance(node.func, ast.Name):
                                func_name = node.func.id
                            elif isinstance(node.func, ast.Attribute):
                                func_name = node.func.attr

                            if func_name == "EvidenceItem":
                                for kw in node.keywords:
                                    if kw.arg == "category":
                                        # Check if it's an attribute access like EvidenceCategory.FOO
                                        if isinstance(kw.value, ast.Attribute):
                                            found_categories.add(kw.value.attr)
                                            self.assertIn(
                                                kw.value.attr,
                                                valid_enum_names,
                                                f"Found invalid EvidenceCategory attribute '{kw.value.attr}' in {file_path}:{kw.lineno}",
                                            )
                                        elif isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                            found_categories.add(kw.value.value)
                                            self.assertIn(
                                                kw.value.value,
                                                valid_enum_values,
                                                f"Found invalid EvidenceCategory literal '{kw.value.value}' in {file_path}:{kw.lineno}",
                                            )
                                        elif isinstance(kw.value, ast.IfExp):
                                            # e.g. category=A if x else B
                                            for branch in [kw.value.body, kw.value.orelse]:
                                                if isinstance(branch, ast.Attribute):
                                                    found_categories.add(branch.attr)
                                                    self.assertIn(branch.attr, valid_enum_names)
                                                elif isinstance(branch, ast.Constant) and isinstance(branch.value, str):
                                                    found_categories.add(branch.value)
                                                    self.assertIn(branch.value, valid_enum_values)

        # Ensure we actually found categories in the codebase
        self.assertGreater(len(found_categories), 5)
        for cat in found_categories:
            self.assertTrue(cat in valid_enum_names or cat in valid_enum_values)

    def test_backend_and_frontend_evidence_categories_match(self):
        """Contract test: verify frontend KNOWN_EVIDENCE_CATEGORIES exactly matches backend EvidenceCategory."""
        frontend_types_path = os.path.join(self.project_root, "frontend", "src", "api", "types.ts")
        self.assertTrue(os.path.exists(frontend_types_path), "Frontend types.ts must exist")

        with open(frontend_types_path, "r", encoding="utf-8") as f:
            content = f.read()

        match = re.search(r"export const KNOWN_EVIDENCE_CATEGORIES\s*=\s*\[(.*?)\]\s*as const;", content, re.DOTALL)
        self.assertIsNotNone(match, "Could not locate KNOWN_EVIDENCE_CATEGORIES in frontend/src/api/types.ts")

        raw_array = match.group(1)
        frontend_categories = set(re.findall(r"['\"]([A-Z_]+)['\"]", raw_array))

        backend_categories = {e.value for e in EvidenceCategory}

        missing_in_frontend = backend_categories - frontend_categories
        missing_in_backend = frontend_categories - backend_categories

        self.assertEqual(
            len(missing_in_frontend),
            0,
            f"Backend evidence categories missing from frontend KNOWN_EVIDENCE_CATEGORIES: {missing_in_frontend}",
        )
        self.assertEqual(
            len(missing_in_backend),
            0,
            f"Frontend KNOWN_EVIDENCE_CATEGORIES has extra categories not in backend: {missing_in_backend}",
        )
        self.assertEqual(frontend_categories, backend_categories)

    def test_instantiate_all_evidence_categories(self):
        """Verify that every EvidenceCategory can be instantiated as a valid EvidenceItem."""
        for cat in EvidenceCategory:
            item = EvidenceItem(
                evidence_id="EV-999",
                category=cat,
                description=f"Testing {cat.value}",
                source="Test Contract",
                parser_version=PARSER_VERSION,
                provenance="Automated test suite",
                severity="INFO",
            )
            self.assertEqual(item.category, cat)
            dumped = item.model_dump()
            self.assertEqual(dumped["category"], cat.value)
