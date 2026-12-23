from google_auth_oauthlib.flow import InstalledAppFlow
flow = InstalledAppFlow.from_client_secrets_file("client_secret.json", ["https://www.googleapis.com/auth/youtube.upload"])
credentials = flow.run_local_server(port=0, access_type="offline", prompt="consent")
print("YOUTUBE_REFRESH_TOKEN=" + str(credentials.refresh_token))
