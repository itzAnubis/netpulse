Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "d:\projects\network"
WshShell.Run "D:\python\Python314\python.exe -m streamlit run app.py --server.address 0.0.0.0 --server.port 8501", 0, False