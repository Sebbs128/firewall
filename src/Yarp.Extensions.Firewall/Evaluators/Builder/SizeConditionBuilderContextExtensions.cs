using Microsoft.Extensions.Logging;

using Yarp.Extensions.Firewall.Configuration;

namespace Yarp.Extensions.Firewall.Evaluators.Builder;

/// <summary>
/// Extensions for adding size/length evaluators.
/// </summary>
public static class SizeConditionBuilderContextExtensions
{
    extension(ConditionBuilderContext context)
    {
        /// <summary>
        /// Adds an evaluator for cookie length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestCookieSizeEvaluator(SizeMatchCondition matchCondition)
        {
            RequestCookieSizeEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for POST parameter length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestPostArgsSizeEvaluator(SizeMatchCondition matchCondition)
        {
            RequestPostArgsSizeEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for query parameter length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestQueryParamSizeEvaluator(SizeMatchCondition matchCondition)
        {
            RequestQueryParamSizeEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request body length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <param name="loggerFactory"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestBodySizeEvaluator(SizeMatchCondition matchCondition, ILoggerFactory loggerFactory)
        {
            RequestBodySizeEvaluator evaluator = new(
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms,
                loggerFactory.CreateLogger<RequestBodySizeEvaluator>());
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request header length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestHeaderSizeEvaluator(SizeMatchCondition matchCondition)
        {
            RequestHeaderSizeEvaluator evaluator = new(
                matchCondition.Selector,
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for request method length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestMethodSizeEvaluator(SizeMatchCondition matchCondition)
        {
            RequestMethodSizeEvaluator evaluator = new(
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }

        /// <summary>
        /// Adds an evaluator for URL path length.
        /// </summary>
        /// <param name="matchCondition"></param>
        /// <returns></returns>
        public ConditionBuilderContext AddRequestPathSizeEvaluator(SizeMatchCondition matchCondition)
        {
            RequestPathSizeEvaluator evaluator = new(
                matchCondition.Operator,
                matchCondition.MatchValue,
                matchCondition.Negate,
                matchCondition.Transforms);
            context.RuleConditions.Add(evaluator);
            return context;
        }
    }
}
