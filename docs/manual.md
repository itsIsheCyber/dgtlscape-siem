1. STARTING THE APP
        - Make sure your servers are running, eg Apache in this case
        - Open 2 PowerShell windows as Admin.
        - Navigate to your filebeat folder, run .\filebeat.exe -e
        - In the other PowerShell window, navigate to your elasticsearch folder, run .\elasticsearch.bat (this ensures the SIEM gets logs)
        - To start the app in python, go to the terminal, ensure the venv is running, navigate to siem_dashboard where 
          manage.py is(cd siem_dashboard), run python manage.py runserver.
        - Go to http://127.0.0.1:8000/ in your browser, login from there.