#include "api.h"
#include "config.h"
#include "utils.h"
#include <string>
#include <algorithm>
#include <map>
#include <glibmm/markup.h>
#include <nlohmann/json.hpp>

std::pair<short, std::string> Api::sendContactUsMessage(std::string name, std::string email, std::string subject, std::string body)
{
    std::string url = ChecksumsApp::URL_API_SEND_CONTACT_US;
    std::map<std::string, std::string> post_data;
    post_data["name"] = name;
    post_data["email"] = email;
    post_data["subject"] = subject;
    post_data["message"] = body;
    std::map<std::string, std::string> headers;
    headers["Accept"] = "application/json";
    return Utils::requestURLWithPost(url, post_data, "", headers);
}

std::pair<short, std::string> Api::findByFileName(std::string file_name, std::string apiToken)
{
  std::string url = ChecksumsApp::URL_API_FIND_BY_NAME;
  if (!apiToken.empty()){
    url = ChecksumsApp::URL_API_FIND_BY_NAME_AUTH;
  }

  std::map<std::string, std::string> post_data;
  post_data["filename"] = file_name;
  std::map<std::string, std::string> headers;
  headers["Accept"] = "application/json";
  return Utils::requestURLWithPost(url, post_data, apiToken, headers);
}

std::pair<short, std::string>  Api::findByChecksums(std::string sha256, std::string sha512, std::string apiToken)
{
    std::string url = ChecksumsApp::URL_API_FIND_BY_CHECKSUMS;
    if (!apiToken.empty()){
      url = ChecksumsApp::URL_API_FIND_BY_CHECKSUMS_AUTH;
    }

    std::map<std::string, std::string> post_data;
    post_data["sha256"] = sha256;
    post_data["sha512"] = sha512;
    std::map<std::string, std::string> headers;
    headers["Accept"] = "application/json";
    return Utils::requestURLWithPost(url, post_data, apiToken, headers);
}

std::string Api::getResultToDisplay(nlohmann::json file_json, std::string local_file_sha256, std::string local_file_sha512,
                                    Result::RESULT_TYPE &result_type)
{
  bool sha512_matched = false;
  bool sha256_matched = false;
  bool verification_failed = false;
  std::string invalid_response = "Invalid response from server received!";

  std::string result;

  bool validated = true;
  if (!file_json.contains("file_name") || !file_json["file_name"].is_string()){
    validated = false;
  }
  else if (!file_json.contains("sha256sum") || (!file_json["sha256sum"].is_null() && !file_json["sha256sum"].is_string())){
    validated = false;
  }
  else if (!file_json.contains("sha512sum") || (!file_json["sha512sum"].is_null() && !file_json["sha512sum"].is_string())){
    validated = false;
  }
  else if (!file_json.contains("public") || !file_json["public"].is_number_integer()){
    validated = false;
  }

  if (validated == false){
    result_type = Result::RESULT_TYPE::WRONG;
    return invalid_response;
  }

  bool is_public = file_json["public"].get<int>() != 0;
  
  std::string software_name = "";
  if (is_public && (!file_json.contains("software_name") || !file_json["software_name"].is_string()) ){
    result_type = Result::RESULT_TYPE::WRONG;
    return invalid_response;
  }

  if (is_public && file_json.contains("software_name") && file_json["software_name"].is_string()) {
    software_name = file_json["software_name"].get<std::string>();
  }

  std::string file_name = file_json["file_name"].get<std::string>();
  std::string remote_sha256sum = file_json["sha256sum"].is_string()? file_json["sha256sum"].get<std::string>() : "";
  std::string remote_sha512sum = file_json["sha512sum"].is_string()?file_json["sha512sum"].get<std::string>():"";

  std::string version = "";
  std::string release_date = "";

  if (file_json.contains("version") && file_json["version"].is_string()){
    version = file_json["version"].get<std::string>();
  }

  if (file_json.contains("release_date") && file_json["release_date"].is_string()){
    release_date = file_json["release_date"].get<std::string>();
  }

  if (remote_sha256sum.empty() && remote_sha512sum.empty()){
    result_type = Result::RESULT_TYPE::WRONG;
    return invalid_response;
  }
  
  std::transform(remote_sha256sum.begin(), remote_sha256sum.end(), remote_sha256sum.begin(), [](unsigned char c) { return std::tolower(c); });
  std::transform(remote_sha512sum.begin(), remote_sha512sum.end(), remote_sha512sum.begin(), [](unsigned char c) { return std::tolower(c); });

  result.append("File name: ");
  result.append(Glib::Markup::escape_text(file_name));
  if (!is_public) {
    result.append("\n(Personal file)");
  }
  result.append("\n");

  std::string matched_checksums = "";
  if (!remote_sha512sum.empty()) {
    if (local_file_sha512 == remote_sha512sum){
      sha512_matched = true;
      matched_checksums.append("\nSha512 matched!");
    }else {
      verification_failed = true;
    }
  }
  
  if (!remote_sha256sum.empty()) {
    if (local_file_sha256 == remote_sha256sum){
      sha256_matched = true;
      matched_checksums.append("\nSha256 matched!");
    }else {
      verification_failed = true;
    }
  }

  if (verification_failed) {
    result.append("\nChecksums <b>DID NOT</b> match!");
    result_type = Result::RESULT_TYPE::WRONG;
  }else{
    result.append(matched_checksums);
    result_type = Result::RESULT_TYPE::CORRECT;
  }

  result.append("\n\n<b><u>Checksums of selected file</u></b>");

  result.append("\n\nSha 256 : ");
  result.append(local_file_sha256);

  result.append("\n\nSha 512 : ");
  result.append(local_file_sha512);

  if (verification_failed) {
    result.append("\n\n<b><u>Checksums in our Database</u></b>");
    if (!remote_sha256sum.empty()){
      result.append("\n\nSha 256 : ");
      if (!sha256_matched){
        result.append("<span foreground='red'>");
      }
      result.append(Glib::Markup::escape_text(remote_sha256sum));
      if (!sha256_matched){
        result.append("</span>");
      }
    }

    if (!remote_sha512sum.empty()){
      result.append("\n\nSha 512 : ");
      if (!sha512_matched){
        result.append("<span foreground='red'>");
      }
      result.append(Glib::Markup::escape_text(remote_sha512sum));
      if (!sha512_matched){
        result.append("</span>");
      }
    }
  }
  
  if (is_public) {
    result.append("\n\nSoftware: ");
    result.append(Glib::Markup::escape_text(software_name));
    result.append("\nVersion: ");
    if (!version.empty()){
      result.append(Glib::Markup::escape_text(version));
    }     
    result.append("\nRelease date: ");
    result.append(Utils::getDateWithMonthAsText(Glib::Markup::escape_text(release_date)));
  }

  std::string not_available_str;
  if (remote_sha256sum.empty()){
    not_available_str.append("\nsha 256");
  }

   if(remote_sha512sum.empty()){
    not_available_str.append("\nsha 512");
  }

  if (!not_available_str.empty()){
    result.append("\n\n<b>* <i>These checksums were not available in our database.</i></b>");
    result.append(not_available_str);
  }

  return result;
}