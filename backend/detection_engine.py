import re


def detect_double_extension(filename):

    filename = filename.lower()

    dangerous = {
        "exe", "scr", "bat", "cmd", "com", "pif"
    }

    documents = {
        "pdf", "doc", "docx", "xls", "xlsx",
        "ppt", "pptx", "jpg", "jpeg",
        "png", "txt", "zip"
    }

    parts = filename.split(".")

    if len(parts) < 3:
        return False

    second_last = parts[-2]
    last = parts[-1]

    return (
        second_last in documents
        and last in dangerous
    )


def detect_random_filename(filename):

    name = filename.split(".")[0]

    pattern = r"^[A-Za-z0-9]{7,}$"

    if re.fullmatch(pattern, name):

        digits = sum(c.isdigit() for c in name)

        letters = sum(c.isalpha() for c in name)

        if digits >= 2 and letters >= 3:

            return True

    return False