from html import escape

def render_name(name):
    return "<p>" + escape(name, quote=True) + "</p>"
