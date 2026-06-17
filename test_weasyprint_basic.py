#!/usr/bin/env python3
"""
Basic WeasyPrint installation test
"""

def test_weasyprint():
    """Test if WeasyPrint is working"""
    try:
        from weasyprint import HTML, CSS
        print("✅ WeasyPrint imported successfully")
        
        # Create a simple HTML document
        html_content = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>WeasyPrint Test</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 40px; }
                h1 { color: #2c3e50; }
                .success { color: #27ae60; font-weight: bold; }
            </style>
        </head>
        <body>
            <h1>WeasyPrint Test Document</h1>
            <p class="success">✅ WeasyPrint is working correctly!</p>
            <p>This PDF was generated using WeasyPrint HTML-to-PDF conversion.</p>
        </body>
        </html>
        """
        
        # Generate PDF
        html = HTML(string=html_content)
        pdf_bytes = html.write_pdf()
        
        # Save to file
        with open('weasyprint_test.pdf', 'wb') as f:
            f.write(pdf_bytes)
        
        print(f"✅ PDF generated successfully: weasyprint_test.pdf ({len(pdf_bytes)} bytes)")
        return True
        
    except ImportError as e:
        print(f"❌ WeasyPrint not installed: {e}")
        print("Install with: pip install weasyprint")
        return False
    except Exception as e:
        print(f"❌ WeasyPrint error: {e}")
        return False

if __name__ == "__main__":
    print("🔍 Testing WeasyPrint Installation")
    print("=" * 40)
    test_weasyprint()
