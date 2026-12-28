using System.Reflection;

namespace Flow.Launcher.Plugin.Vaultwarden.Tests.Fakes
{
    /// <summary>
    ///     A Flow API that only searches. Everything else does nothing.
    /// </summary>
    public class FlowApi : DispatchProxy
    {
        #region Public Methods

        #region Create

        /// <summary>
        ///     Creates the API.
        /// </summary>
        /// <returns>The API.</returns>
        public static IPublicAPI Create() => Create<IPublicAPI, FlowApi>();

        #endregion

        #endregion

        #region Protected Methods

        #region Invoke

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(IPublicAPI.FuzzySearch)) return targetMethod.ReturnType.IsValueType && targetMethod.ReturnType != typeof(void) ? Activator.CreateInstance(targetMethod.ReturnType) : null;

            var found = ((string)args![1]!).Contains((string)args[0]!, StringComparison.OrdinalIgnoreCase);
            return new Flow.Launcher.Plugin.SharedModels.MatchResult(found, Flow.Launcher.Plugin.SharedModels.SearchPrecisionScore.Regular, [], found ? 100 : 0);
        }

        #endregion

        #endregion
    }
}
