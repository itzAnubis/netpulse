' Launch the dashboard elevated so Windows Firewall policies can be applied.
' Requires the same hardcoded paths as run_server.vbs.
Set Shell = CreateObject("Shell.Application")
Shell.ShellExecute "D:\python\Python314\python.exe", _
    "-m streamlit run app.py --server.address 0.0.0.0 --server.port 8501", _
    "d:\projects\network", "runas", 1
