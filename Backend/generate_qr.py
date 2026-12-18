import qrcode

url = "https://example.com"

qr = qrcode.make(url)
qr.save("test_normal.png")

print("QR code generated successfully!")