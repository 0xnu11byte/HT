from pyverilog.vparser.parser import parse

def extract_ast_features(file_path):

    ast, _ = parse([file_path])

    features = {
        "num_modules": 0,
        "num_always": 0,
        "num_if": 0,
        "num_case": 0,
        "num_assign": 0
    }

    def traverse(node):
        node_type = type(node).__name__

        if node_type == "ModuleDef":
            features["num_modules"] += 1

        elif node_type == "Always":
            features["num_always"] += 1

        elif node_type == "IfStatement":
            features["num_if"] += 1

        elif node_type == "CaseStatement":
            features["num_case"] += 1

        elif node_type == "Assign":
            features["num_assign"] += 1

        for c in node.children():
            traverse(c)

    traverse(ast)

    return features