#include "AlertManager.h"
#include <fstream>

void load_env() {
    std::ifstream env_file(".env");
    std::string line;
    while (std::getline(env_file, line)) {
        // Skip comments and empty lines
        if (line.empty() || line[0] == '#') continue;

        size_t delimiter_pos = line.find('=');
        if (delimiter_pos != std::string::npos) {
            std::string key = line.substr(0, delimiter_pos);
            if(key != "FROM_MAIL" && key != "PASSWORD") continue; // load only relevant vars
            std::string value = line.substr(delimiter_pos + 1);
            // setenv(key, value, overwrite) - 1 means overwrite
            setenv(key.c_str(), value.c_str(), 1);
        }
    }
}

struct UploadStatus {
    int lines_read;
};

static std::vector<std::string> payload_text = {
};

// 2. Callback function to feed data to Curl
static size_t payload_source(char *ptr, size_t size, size_t nmemb, void *userp) {
    struct UploadStatus *upload_ctx = (struct UploadStatus *)userp;
    const char *data;

    if ((size == 0) || (nmemb == 0) || ((size*nmemb) < 1)) {
        return 0;
    }

    if (upload_ctx->lines_read < payload_text.size()) {
        data = payload_text[upload_ctx->lines_read].c_str();
        size_t len = strlen(data);
        memcpy(ptr, data, len);
        upload_ctx->lines_read++;
        return len;
    }

    return 0;
}

void SendAlert(const std::string &alert_message, DatabaseManager& db) {

    std::string Email = db.get_email_for_alerts();
    if (Email.empty()) {
        std::cerr << "No email configured for alerts. Please set an email in the database." << std::endl;
        return;
    }
    CURL *curl;
    CURLcode res = CURLE_OK;
    struct curl_slist *recipients = NULL;
    struct UploadStatus upload_ctx = { 0 };

    // Initialize Curl
    curl = curl_easy_init();

    if(curl) {
        // Gmail SMTP Server example
        const std::string SMTP_URL  = "smtps://smtp.gmail.com:465"; 

        load_env();
        const char* env_user = std::getenv("FROM_MAIL");
        const char* env_pass = std::getenv("PASSWORD");
        if (!env_user || !env_pass) 
        {
            std::cerr << "CRITICAL: Environment variables not found!" << std::endl;
            
        }

        // 1. Set credentials
        curl_easy_setopt(curl, CURLOPT_USERNAME, env_user);
        curl_easy_setopt(curl, CURLOPT_PASSWORD, env_pass);

        // 2. Set the URL (smtps:// for secure connection)
        curl_easy_setopt(curl, CURLOPT_URL, SMTP_URL.c_str());


        curl_easy_setopt(curl, CURLOPT_HTTPAUTH, (long)CURLAUTH_ANY);

        // 3. Set the sender (MAIL FROM)
        curl_easy_setopt(curl, CURLOPT_MAIL_FROM, env_user);

        // 4. Set the recipients (RCPT TO)
        recipients = curl_slist_append(recipients, Email.c_str());
        curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, recipients);

        // 5. Set the callback function to read the payload
        payload_text.push_back("Subject: IDPS Alert\n\n"); // Email subject
        payload_text.push_back(alert_message + "\r\n");
        curl_easy_setopt(curl, CURLOPT_READFUNCTION, payload_source);
        curl_easy_setopt(curl, CURLOPT_READDATA, &upload_ctx);
        curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);

        // 6. Security settings (Verify SSL)
        // In production, keep this enabled. For testing locally, you might need to disable verification
        // if you don't have CA certificates set up correctly on your machine.
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L); 
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);

        // --- SEND EMAIL ---
        std::cout << "Sending email..." << std::endl;
        res = curl_easy_perform(curl);

        // Check for errors
        if(res != CURLE_OK)
            fprintf(stderr, "curl_easy_perform() failed: %s\n", curl_easy_strerror(res));
        else
            std::cout << "Email sent successfully!" << std::endl;

        // Cleanup
        curl_slist_free_all(recipients);
        curl_easy_cleanup(curl);
    }

    return;
}


